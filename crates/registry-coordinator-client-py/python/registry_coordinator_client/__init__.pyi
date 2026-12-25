from typing import Generic, Literal, NotRequired, TypeAlias, TypedDict, TypeVar

JsonScalar: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]
# Run identifiers are lowercase hyphenated UUIDs, checked by the native
# binding before any request is sent.
RunId: TypeAlias = str
# RFC 3339 instants, parsed by the runtime.
Instant: TypeAlias = str
# Coordinator-authored operation identifier.
OperationId: TypeAlias = str

class StartRunRequest(TypedDict):
    workflow: str
    workflowRevision: str
    input: JsonValue

CoordinatorReasonCode: TypeAlias = Literal[
    "receiver-recovered",
    "response-lost",
    "settled-out-of-band",
    "request-withdrawn",
    "superseded",
    "database-restore",
    "incident",
    "other",
]

# A reason that needs no reference, because the original service confirms the work.
SourceConfirmationReason: TypeAlias = Literal[
    "receiver-recovered",
    "response-lost",
    "settled-out-of-band",
    "request-withdrawn",
    "superseded",
    "database-restore",
    "incident",
]

class _OperatorReasonOptional(TypedDict, total=False):
    operatorReference: str

class OperatorReason(_OperatorReasonOptional):
    reasonCode: CoordinatorReasonCode

# code is the failure code of the inspected run. Coordinator requires it for
# caller-changed, database-changed, repeat-too-late and send-record-missing: it says that somebody
# looked at the receiver, and the command goes out again.
class _ExpectedRetryOptional(TypedDict, total=False):
    code: str

class ExpectedRetry(_ExpectedRetryOptional):
    step: str
    generation: int

# checked ends a run whose command is in doubt, because somebody looked for its
# effect there. It takes an operatorReference, and nothing is sent again. attempt is
# the attempt of the inspected step, always and only with checked: if Coordinator sent
# the command again since then, it refuses the cancel.
class _ExpectedCancelOptional(TypedDict, total=False):
    checked: Literal["receiver", "payment-provider"]
    attempt: int

# held says whether the inspected run had the failure code definition-refused.
class ExpectedCancel(_ExpectedCancelOptional):
    step: str
    generation: int
    held: bool

class WorkflowContract(TypedDict):
    workflow: str
    workflowRevision: str
    input: JsonValue
    outcomes: dict[str, JsonValue]

class CaseReference(TypedDict):
    """The reference of a case, for the operators of its workflow only."""

    # The name that the owner of the procedure gave the field.
    label: str
    # None when the start had no value there, or one of another form.
    value: str | None

class RunStatus(TypedDict):
    runId: RunId
    workflow: str
    # The authored title of the workflow the run was admitted on; None when it
    # has none.
    workflowLabel: str | None
    # The reference that the operators of this workflow know the case by. None
    # for a requester, for a workflow whose owner named no field for it, and
    # after erasure.
    caseReference: CaseReference | None
    workflowRevision: str

    bindingDigest: str
    step: str
    # The authored label of the current step in the workflow definition the
    # run was admitted on; None when the step has none.
    stepLabel: str | None
    state: str
    outcome: str | None
    output: JsonValue | None
    failureCode: str | None
    # Where a refused call input left its operation contract, as an RFC 6901
    # pointer that names no value.
    failurePath: str | None
    admittedAt: Instant
    deadlineAt: Instant
    nextDueAt: Instant | None
    uncertain: bool
    restoreReviewRequired: bool
    cancelRequested: bool
    authoredCancelRequested: bool
    # The office that must act on this run now, for operators only. It does not
    # settle an uncertain call or make one safe to repeat.
    office: str | None
    # The name of office, for operators only. A package built before v0.62.0
    # has none, so show the identifier then.
    officeLabel: str | None
    # Why the newer revision that a correction last read answers nothing. The run
    # keeps waiting, and the code remains after the correction is overdue.
    revisionFinding: str | None
    # When this run's follow-up work was handed to its office, for operators
    # only.
    followUpRecordedAt: Instant | None
    # Who closed this run's follow-up work, for operators only. With "person",
    # no service confirmed the outcome.
    followUpResolvedBy: ResolvedBy | None
    # When the run entered the stop that state shows. A run that stops again
    # after a retry has the time of the last stop. None while the run goes on.
    stoppedAt: Instant | None

class HoldDetail(TypedDict):
    """The records and date behind a held step."""

    date: str
    recordIds: list[str]

class _StepStatusOptional(TypedDict, total=False):
    # What a person needs to clear a hold: for in-force-ambiguous, the two
    # records in force and the date.
    holdDetail: HoldDetail
    # The configured name of the connection this step calls. For a wait it is
    # the connection of the step it observes. Absent for a step that calls
    # nothing, and when the run's definition cannot be read.
    connection: str

class StepStatus(_StepStatusOptional):
    step: str
    state: str
    generation: int
    attempt: int
    nextDueAt: Instant | None
    leaseExpiresAt: Instant | None
    commandPrepared: bool
    uncertain: bool
    receiptExpired: bool
    failureCode: str | None
    # Where a refused call input left its operation contract, as an RFC 6901
    # pointer that names no value.
    failurePath: str | None

RetryBlockReason: TypeAlias = Literal[
    "not-recoverable",
    "deadline-reached",
    "receipt-expired",
    "binding-changed",
    "other-binding-live",
    "snapshot-incompatible",
    "cancelled",
    "restore-hold",
    "restore-review-required",
    "payload-erased",
    "evaluation-uncertain",
    "mutation-uncertain",
]
OperationEffect: TypeAlias = Literal["read", "mutation", "evaluation"]
OperationKeyRequirement: TypeAlias = Literal["none", "required"]
OperationRecovery: TypeAlias = Literal[
    "read-again", "same-command-and-receipt", "same-command", "hold-after-dispatch",
]

class OperationIdentity(TypedDict):
    """Pinned public contract metadata. It does not establish current authority."""

    id: OperationId
    version: int
    product: str
    effect: OperationEffect
    keyRequirement: OperationKeyRequirement
    requiresPreparation: bool
    recovery: OperationRecovery
    readReceipt: bool

class _RecoveryStatusOptional(TypedDict, total=False):
    operation: OperationIdentity
    nextAction: Literal["reconcile"]
    # The connection of the current step, as on its entry in steps.
    connection: str
    # Until when the same command can go again without a second effect, by what
    # the operator declared about the service.
    repeatableUntil: str
    retryAuthorized: bool

class RecoveryStatus(_RecoveryStatusOptional):
    retryAllowed: bool
    reason: RetryBlockReason | None

EffectState: TypeAlias = Literal["accepted", "unknown"]
class EffectStatus(TypedDict):
    step: str
    operation: OperationIdentity
    operationRevision: str
    # The configured name of the connection this step calls.
    connection: NotRequired[str]
    state: EffectState

class _LastObservationOptional(TypedDict, total=False):
    turn: str
    handoffRefusal: str

class LastObservation(_LastObservationOptional):
    """The latest answered read of a followed BReg Proposal. stateSince is when
    Coordinator first saw the current state and turn, not when BReg entered it."""

    state: str
    submissionVersion: int
    observedAt: Instant
    stateSince: Instant

class _WaitStatusOptional(TypedDict, total=False):
    lastObservation: LastObservation
    requestLink: str

class WaitStatus(_WaitStatusOptional):
    step: str
    acceptedStep: str
    completion: str
    completionRevision: str
    timeoutAt: Instant
    nextObservationAt: Instant | None
    notBefore: Instant
    minimumIntervalSeconds: int
    observations: int
    observationLimit: int

WorkResolution: TypeAlias = Literal["source-confirmation-required", "recorded-reference"]
ResolvedBy: TypeAlias = Literal["service", "person"]

class FollowUpStatus(TypedDict):
    office: str
    work: str
    resolution: WorkResolution
    recordedAt: Instant
    resolvedAt: Instant | None
    resolvedBy: NotRequired[ResolvedBy]
    requestLink: NotRequired[str]
    continuation: NotRequired[RunId]
    noticeRequired: NotRequired[bool]
    requestMayBeOpen: NotRequired[bool]

ReminderState: TypeAlias = Literal["unknown", "retry", "accepted", "rejected"]

class ReminderStatus(TypedDict):
    step: str
    visit: int
    state: ReminderState
    recordedAt: Instant
    # Set when a person closed an "unknown" message for which Messaging holds
    # no receipt. Nobody knows whether it arrived.
    resolvedAt: NotRequired[Instant]
    resolvedBy: NotRequired[Literal["person"]]

ReceiptCheckResult: TypeAlias = Literal[
    "confirmed", "not-confirmed", "still-unknown", "unavailable",
]

class ReceiptCheck(TypedDict):
    """What the lookup of an original receipt found. It never permits anything:
    offer a retry only when retryAllowed and retryAuthorized are true."""

    # not-confirmed does not show that the request never arrived. With
    # still-unknown the payment service has the request and does not know how it
    # ended, so money may have moved. unavailable says nothing about the request.
    result: ReceiptCheckResult
    # True only with unavailable, when a later lookup meets the same cause and
    # an administrator has to look at the connection or the service.
    lasting: bool

class RunInspection(TypedDict):
    run: RunStatus
    steps: list[StepStatus]
    effects: list[EffectStatus]
    waits: list[WaitStatus]
    recovery: RecoveryStatus
    followUp: NotRequired[FollowUpStatus]
    reminders: NotRequired[list[ReminderStatus]]
    # Only in the answer of reconcile.
    receiptCheck: NotRequired[ReceiptCheck]

RunListState: TypeAlias = Literal[
    "running",
    "finished",
    "failed",
    "cancelled",
    "cancelled-after-effect",
    "expired",
    "attention",
    "cancel-requested",
]

ProposalTurn: TypeAlias = Literal["party", "official", "nobody"]

RunListOrder: TypeAlias = Literal["admitted", "deadline"]

class _RunListOptional(TypedDict, total=False):
    nextCursor: str

class RunList(_RunListOptional):
    """One stable page of runs the caller may read, in the requested order."""

    runs: list[RunStatus]

class WaitingCount(TypedDict):
    """The runs of a group that wait now for an answer at their step."""

    count: int
    oldestStartedAt: str | None
    endingSoon: int

class RunGroup(TypedDict):
    """Current runs with the same workflow, revision, step, state, failure code and doubt."""

    workflow: str
    workflowLabel: str | None
    workflowRevision: str
    step: str
    stepLabel: str | None
    state: RunListState
    # Use failure_code="none" in list when this is None.
    failureCode: str | None
    uncertain: bool
    # The configured name of the connection that the step calls.
    connection: str | None
    count: int
    earliestAdmittedAt: str
    latestAdmittedAt: str
    earliestStoppedAt: str | None
    latestStoppedAt: str | None
    # None for runs that have ended.
    nearestDeadlineAt: str | None
    deadlineSoon: int
    waiting: WaitingCount

class OfficeWorkCount(TypedDict):
    """Open handovers of one office in one workflow."""

    workflow: str
    # None when the newest open work of the office cannot be read.
    office: str | None
    officeLabel: str | None
    count: int
    oldestRecordedAt: str

class CountScope(TypedDict):
    workflows: list[str]

class RanOutStep(TypedDict):
    """Runs, not visits, by the step where they were when they ran out of time."""

    workflow: str
    workflowLabel: str | None
    workflowRevision: str
    step: str
    stepLabel: str | None
    # Includes runs that reached their limit with an unknown result.
    byCaseLimit: int
    byWaitLimit: int

# The period does not include "to".
RanOutCounts = TypedDict("RanOutCounts", {"from": str, "to": str, "steps": list[RanOutStep]})

class RunCounts(TypedDict):
    """One run can be in each of these numbers, so do not add them up."""

    observedAt: str
    scope: CountScope
    # More groups, offices or steps exist than the answer holds. It keeps
    # stopped runs first and then the nearest time limit, the oldest office
    # work, and the steps with the most runs.
    truncated: bool
    deadlineBefore: str
    waitEndsBefore: str
    groups: list[RunGroup]
    officeWork: list[OfficeWorkCount]
    # Runs, not reminders.
    runsWithUnconfirmedReminder: int
    # Among the runs still kept.
    ranOut: RanOutCounts

class HistoryEntry(TypedDict):
    """One thing that happened to a run. Accept a kind or cause that you do not know."""

    recordedAt: str
    kind: str
    step: str
    stepLabel: str | None
    # Counts repeated calls, waits and corrections of the same step, from 1.
    visit: int | None
    # The attempts of a call, or how often a wait read its service.
    attempts: int | None
    # The next step, the action, the state, or what a check found.
    result: str | None
    # The label of the step in result, when result is the next step.
    resultLabel: NotRequired[str]
    cause: str | None
    reasonCode: str | None
    operatorReference: str | None

class RunHistory(TypedDict):
    """One page of what happened to a run, oldest first."""

    runId: RunId
    workflow: str
    # The revision that the run was admitted with, and keeps.
    workflowRevision: str
    # Whether the history begins with the start of the run.
    complete: bool
    items: list[HistoryEntry]
    nextCursor: NotRequired[str]

class RetryScheduled(TypedDict):
    """The runtime accepted a same-command retry; the worker has not run it yet."""

    runId: RunId
    status: Literal["retry-scheduled"]

T = TypeVar("T")

class Complete(TypedDict, Generic[T]):
    kind: Literal["complete"]
    value: T

CoordinatorErrorKind: TypeAlias = Literal[
    "configuration", "invalid-request", "transport", "problem", "protocol",
]
CoordinatorProtocolFailure: TypeAlias = Literal[
    "header-bounds", "media-type", "body", "problem", "status",
    "case-reference-unanswered", "protocol",
]

class CoordinatorClientError(Exception):
    kind: CoordinatorErrorKind
    # The `family.reason` code of the Coordinator's RFC 9457 problem document,
    # such as "run.not-visible"; set only when kind is "problem".
    code: str | None
    status: int | None
    transport_kind: str | None
    protocol_failure: CoordinatorProtocolFailure | None
    # Whether the call may have taken effect although this error was raised:
    # a timeout or broken exchange after sending, an unusable answer, or a
    # 5xx. When True after `start`, recover by sending it again with the same
    # identity, key, workflow, revision and input; a new key could admit a second run. When True
    # after `retry_same` or `cancel`, which take no key and are never resent,
    # read the run before asking again. False for a configuration or request
    # defect, a connection never established, and every 4xx refusal.
    outcome_unknown: bool

class CoordinatorClient:
    def __init__(self, base_url: str, attempt_timeout_seconds: float | None = None, connect_timeout_seconds: float | None = None, maximum_response_bytes: int | None = None, user_agent: str | None = None, trusted_root_certificates: bytes | None = None, maximum_mutation_retries: int | None = None, refuse_development_peer: bool = False) -> None: ...
    # Admit `{workflow, workflowRevision, input}` under the caller's key; resent under the same key
    # up to `maximum_mutation_retries` times when the outcome is unknown. The key
    # is scoped to the caller and the workflow, so the same key under two workflows
    # starts two runs, and an allowed workflow the deployment does not serve is
    # refused with 404 `workflow.not-served`, a known outcome never resent.
    # Fresh starts must match the active revision. Unknown-admission recovery keeps
    # the original revision even after activation changes.
    def start(self, token: str, idempotency_key: str, request: StartRunRequest) -> Complete[RunStatus]: ...
    # Discover the active typed contract under current start authority; starts no run.
    def workflow(self, token: str, workflow: str) -> Complete[WorkflowContract]: ...
    def status(self, token: str, run_id: RunId) -> Complete[RunStatus]: ...
    def inspect(self, token: str, run_id: RunId) -> Complete[RunInspection]: ...
    # What happened to a run, oldest entry first. limit is 1 to 100. Requires
    # inspection access and never permits an action.
    def history(self, token: str, run_id: RunId, limit: int, cursor: str | None = None) -> Complete[RunHistory]: ...
    # Observe the original operation's receipt; never resubmits the operation.
    def reconcile(self, token: str, run_id: RunId, reason: OperatorReason) -> Complete[RunInspection]: ...
    # Schedule the run's saved command again, unchanged, when its inspection
    # allows a retry. Takes no key, so it is sent exactly once. `reason` is
    # checked before sending (`operatorReference` is required with "other").
    def retry_same(self, token: str, run_id: RunId, reason: OperatorReason) -> Complete[RetryScheduled]: ...
    # Retry only while the run is still at the exact step and positive
    # generation observed by the caller, with the code if one is named. The expectation is checked before
    # sending, and the request is sent exactly once.
    def retry_same_if(self, token: str, run_id: RunId, reason: OperatorReason, expected: ExpectedRetry) -> Complete[RetryScheduled]: ...
    # Stop further progression; never undoes a product effect. Takes no key,
    # so it is sent exactly once. `reason` is checked as for `retry_same`.
    def cancel(self, token: str, run_id: RunId, reason: OperatorReason) -> Complete[RunStatus]: ...
    # Cancel only while the step, its generation and the hold of the run are
    # still those that the caller inspected. A held run ends without the cancel
    # route of its workflow, and a cancel cannot be undone.
    def cancel_if(self, token: str, run_id: RunId, reason: OperatorReason, expected: ExpectedCancel) -> Complete[RunStatus]: ...
    # The five actions below take no key and are sent exactly once. After an
    # error whose `outcome_unknown` is True, inspect the run before asking
    # again. An office reference follows the `operatorReference` syntax and is
    # checked before sending; keep personal data out of it.
    # Check one unknown reminder against its original Messaging receipt; the
    # reminder is never sent again. `step` and `visit` (1 to 256) come from the
    # inspected `reminders`. Requires workflow recovery access. A complete
    # answer shows that step and visit as accepted.
    def reconcile_reminder(self, token: str, run_id: RunId, step: str, visit: int, reason: OperatorReason) -> Complete[RunInspection]: ...
    # Close one unconfirmed message of an ended run with a reference. The
    # service asks Messaging first: with a receipt the answer shows "accepted".
    # Without one the state stays "unknown" with resolvedBy "person".
    def settle_reminder(self, token: str, run_id: RunId, step: str, visit: int, operator_reference: str) -> Complete[RunInspection]: ...
    # Record the responsible office's settlement of a "recorded-reference"
    # handover. Sends reason "settled-out-of-band" and leaves the run's
    # outcome unchanged. The answer shows the handover resolved.
    def resolve_follow_up(self, token: str, run_id: RunId, operator_reference: str) -> Complete[RunInspection]: ...
    # Ask the service that issued a handover's receipt to confirm the work, for
    # a "source-confirmation-required" handover. A refusal leaves it open. The
    # answer shows the handover resolved.
    def confirm_follow_up(self, token: str, run_id: RunId, reason_code: SourceConfirmationReason) -> Complete[RunInspection]: ...
    # Ask for the linked run after a late decision, where a designated office
    # is authorized to act. Sends reason "other". The answer is the linked
    # run's status, never the original run's; after an uncertain answer,
    # inspect the original run for `continuation`.
    def accept_late_decision(self, token: str, run_id: RunId, operator_reference: str) -> Complete[RunStatus]: ...
    # Record two distinct references on the original run: the office's outcome
    # and its notice receipt. The answer shows the handover resolved.
    def resolve_late_decision(self, token: str, run_id: RunId, outcome_reference: str, notice_reference: str) -> Complete[RunInspection]: ...
    # Current runs, open office work and unconfirmed reminders in the workflows
    # that the caller may inspect. deadline_before and wait_ends_before are
    # RFC 3339 times, 24 hours and two days ahead if absent. ran_out_after and
    # ran_out_before are the period for runs that ran out of time: both or
    # none, at most 31 days apart, and the last seven days if absent.
    def counts(self, token: str, workflow: str | None = None, deadline_before: str | None = None, wait_ends_before: str | None = None, ran_out_after: str | None = None, ran_out_before: str | None = None) -> Complete[RunCounts]: ...

    # One stable page of caller-visible runs. Pass nextCursor unchanged with
    # the same caller, filters and order. All filters apply together.
    # attention=True selects the effective states attention and failed.
    # proposal selects runs waiting on that BReg Proposal; turn selects runs
    # whose Proposal wait last showed that turn. outcome selects runs that
    # finished with that workflow outcome, matched exactly; it is 1 to 64
    # letters, digits, hyphens or underscores, checked before sending.
    # office selects open handovers and stopped runs, and requires workflow inspection access.
    # unknown_reminders=True selects runs with an unconfirmed reminder or
    # correction notice, including closed runs without a handover, and requires
    # workflow inspection access. rejected_reminders=True selects runs with one
    # that was not sent, and retry_reminders=True runs with a correction notice
    # that has not gone out yet. Use one of the three. False and None leave the
    # filter out.
    # workflow_revision and step need workflow. failure_code is exact, or
    # "none" for runs without one. uncertain is about the current step.
    # current=True selects runs that have not ended, or that ended with an
    # unknown result or an unconfirmed reminder. waiting=True selects runs that
    # wait now for an answer at their current step. deadline_before and
    # wait_ends_before are RFC 3339 times. open_work=True selects runs with an
    # open handover, and with office leaves out its stopped runs. current,
    # waiting, wait_ends_before and open_work require inspection access.
    # ran_out "wait" selects runs that had a wait which reached its own limit,
    # and "case" runs that reached the limit of the case, from ran_out_after
    # until ran_out_before, at most 31 days. ran_out_step is the step where the
    # run was then, and needs workflow. ran_out requires inspection access.
    # case_reference selects the cases with exactly this reference: 1 to 64
    # ASCII letters, digits and . _ : / # -. It is for the operators of a
    # workflow, and is sent as a header and not in the address.
    # order "deadline" gives the nearest time limit first, and only runs that
    # have not ended.
    # Declared last: mypy reads `list` in any later annotation in this class
    # as this method.
    def list(self, token: str, limit: int, cursor: str | None = None, state: RunListState | None = None, attention: bool | None = None, proposal: str | None = None, turn: ProposalTurn | None = None, outcome: str | None = None, office: str | None = None, unknown_reminders: bool | None = None, workflow: str | None = None, workflow_revision: str | None = None, step: str | None = None, failure_code: str | None = None, uncertain: bool | None = None, current: bool | None = None, waiting: bool | None = None, deadline_before: str | None = None, wait_ends_before: str | None = None, open_work: bool | None = None, order: RunListOrder | None = None, ran_out: Literal["wait", "case"] | None = None, ran_out_step: str | None = None, ran_out_after: str | None = None, ran_out_before: str | None = None, rejected_reminders: bool | None = None, retry_reminders: bool | None = None, case_reference: str | None = None) -> Complete[RunList]: ...

__version__: str
