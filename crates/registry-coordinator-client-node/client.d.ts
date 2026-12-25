/** An integer for which `Number.isSafeInteger` is true. */
export type SafeInteger = number
/** A lowercase hyphenated UUID, checked before any request is sent. */
export type RunId = string
/** An RFC 3339 instant returned by Coordinator. */
export type Instant = string
export type JsonScalar = string | number | boolean | null
export type JsonValue = JsonScalar | ReadonlyArray<JsonValue> | { readonly [key: string]: JsonValue }

export interface CoordinatorClientConfig {
  baseUrl: string
  refuseDevelopmentPeer?: boolean
  attemptTimeoutMilliseconds?: SafeInteger
  connectTimeoutMilliseconds?: SafeInteger
  maximumResponseBytes?: SafeInteger
  userAgent?: string
  /** Additional trust roots for the deployment, as PEM text. */
  trustedRootCertificates?: string
  /**
   * How many times an admission whose outcome is unknown is resent,
   * identically and under the same idempotency key, before its error is
   * returned: a whole number from 0 to 2, default 2; 0 sends it once. Any
   * other value is a `configuration` error.
   */
  maximumMutationRetries?: SafeInteger
}

export interface StartRunRequest { workflow: string; workflowRevision: string; input: JsonValue }

/** Closed operator reason codes recorded in the audit journal in clear. */
export type CoordinatorReasonCode =
  | 'receiver-recovered'
  | 'response-lost'
  | 'settled-out-of-band'
  | 'request-withdrawn'
  | 'superseded'
  | 'database-restore'
  | 'incident'
  | 'other'

/** A reason that needs no reference, because the original service confirms the work. */
export type SourceConfirmationReason = Exclude<CoordinatorReasonCode, 'other'>

/**
 * Why an operator acts: a closed reason code and an optional external
 * tracker reference (`^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}$`). Required when
 * `reasonCode` is `'other'`.
 */
export interface OperatorReason {
  reasonCode: CoordinatorReasonCode
  operatorReference?: string
}

/** The inspected step and generation that must still be current for a retry. */
export interface ExpectedRetry {
  step: string
  generation: SafeInteger
  /**
   * The failure code of the inspected run. Coordinator requires it for `caller-changed`,
   * `database-changed`, `repeat-too-late` and `send-record-missing`: it says that somebody looked at the
   * receiver, and the command goes out again.
   */
  code?: string
}

/** What the inspection showed before a cancel, which cannot be undone. */
export interface ExpectedCancel {
  step: string
  generation: SafeInteger
  /** Whether the run was held with `definition-refused`. It then ends without the cancel route of its workflow. */
  held: boolean
  /**
   * Ends a run whose command is in doubt, because somebody looked for its effect there: at the service
   * that received the command, or for a payout at the payment provider's own statement. Takes an
   * `operatorReference` and `attempt`. Nothing is sent again, and the result stays unknown. A receipt
   * that is found settles the step instead, and Coordinator refuses the cancel.
   */
  checked?: 'receiver' | 'payment-provider'
  /**
   * The `attempt` of the step from the inspection, always and only with `checked`. If Coordinator sent the
   * command again since then, it refuses the cancel, and somebody has to look again.
   */
  attempt?: SafeInteger
}

/** The active compiled contract under current start authority. */
export interface WorkflowContract {
  workflow: string
  workflowRevision: string
  input: JsonValue
  outcomes: { readonly [name: string]: JsonValue }
}

/** The reference of a case, for the operators of its workflow only. */
export interface CaseReference {
  /** The name that the owner of the procedure gave the field. */
  label: string
  /** Null when the start had no value there, or one of another form. */
  value: string | null
}

export interface RunStatus {
  runId: RunId
  workflow: string
  /** The authored title of the workflow the run was admitted on; null when it has none. */
  workflowLabel?: string | null
  /** The reference that the operators of this workflow know the case by. Null for a requester, for a workflow whose owner named no field for it, and after erasure. */
  caseReference?: CaseReference | null
  workflowRevision: string

  bindingDigest: string
  step: string
  /** The authored label of the current step in the workflow definition the run was admitted on; null when the step has none. */
  stepLabel?: string | null
  state: string
  outcome?: string | null
  output?: JsonValue | null
  failureCode?: string | null
  /** Where a refused call input left its operation contract, as an RFC 6901 pointer that names no value. */
  failurePath?: string | null
  admittedAt: Instant
  deadlineAt: Instant
  nextDueAt?: Instant | null
  uncertain: boolean
  restoreReviewRequired: boolean
  cancelRequested: boolean
  authoredCancelRequested: boolean
  /** The office that must act on this run now, for operators only. It does not settle an uncertain call or make one safe to repeat. */
  office?: string | null
  /** The name of `office`, for operators only. A package built before v0.62.0 has none, so show the identifier then. */
  officeLabel?: string | null
  /** Why the newer revision that a correction last read answers nothing. The run keeps waiting, and the code remains after the correction is overdue. */
  revisionFinding?: 'revision-unrecognized' | 'revision-before-request' | null
  /** When this run's follow-up work was handed to its office, for operators only. */
  followUpRecordedAt?: Instant | null
  /** Who closed this run's follow-up work, for operators only. With `person`, no service confirmed the outcome. */
  followUpResolvedBy?: ResolvedBy | null
  /** When the run entered the stop that `state` shows. A run that stops again after a retry has the time of the last stop. It is absent while the run goes on. */
  stoppedAt?: Instant | null
}

export interface StepStatus {
  step: string
  state: string
  generation: SafeInteger
  attempt: SafeInteger
  nextDueAt?: Instant | null
  leaseExpiresAt?: Instant | null
  commandPrepared: boolean
  uncertain: boolean
  receiptExpired: boolean
  failureCode?: string | null
  /** Where a refused call input left its operation contract, as an RFC 6901 pointer that names no value. */
  failurePath?: string | null
  /** What a person needs to clear a hold: for `in-force-ambiguous`, the two records in force and the date. */
  holdDetail?: HoldDetail
  /** The configured name of the connection this step calls. For a wait it is the connection of the step it observes. It is absent for a step that calls nothing, and when the run's definition cannot be read. */
  connection?: string
}

/** The records and date behind a held step. */
export interface HoldDetail {
  date: string
  recordIds: string[]
}

export type RetryBlockReason =
  | 'not-recoverable'
  | 'deadline-reached'
  | 'receipt-expired'
  | 'binding-changed'
  | 'other-binding-live'
  | 'snapshot-incompatible'
  | 'cancelled'
  | 'restore-hold'
  | 'restore-review-required'
  | 'payload-erased'
  | 'evaluation-uncertain'
  | 'mutation-uncertain'

/** Coordinator-authored operation identifier. */
export type OperationId = string
export type OperationEffect = 'read' | 'mutation' | 'evaluation'
export type OperationKeyRequirement = 'none' | 'required'
export type OperationRecovery = 'read-again' | 'same-command-and-receipt' | 'same-command' | 'hold-after-dispatch'

/** Pinned public contract metadata. It does not establish current authority. */
export interface OperationIdentity {
  id: OperationId
  version: SafeInteger
  product: string
  effect: OperationEffect
  keyRequirement: OperationKeyRequirement
  requiresPreparation: boolean
  recovery: OperationRecovery
  readReceipt: boolean
}

export interface RecoveryStatus {
  retryAllowed: boolean
  /** Current caller authority when the Coordinator reports it. */
  retryAuthorized?: boolean
  reason?: RetryBlockReason | null
  operation?: OperationIdentity
  /** Check the original receipt without resending the linked write. */
  nextAction?: 'reconcile'
  /** The connection of the current step, as on its entry in `steps`. */
  connection?: string
  /** Until when the same command can go again without a second effect, by what the operator declared about the service. */
  repeatableUntil?: string
}

export type EffectState = 'accepted' | 'unknown'
export interface EffectStatus {
  step: string
  operation: OperationIdentity
  operationRevision: string
  /** The configured name of the connection this step calls. */
  connection?: string
  state: EffectState
}
/**
 * The latest answered read of a followed BReg Proposal. It carries no
 * Proposal input and names no person. `stateSince` is when Coordinator first
 * saw the current state and turn, not when BReg entered it.
 */
export interface LastObservation {
  state: string
  turn?: string
  submissionVersion: SafeInteger
  handoffRefusal?: string
  observedAt: Instant
  stateSince: Instant
}
export interface WaitStatus {
  step: string
  acceptedStep: string
  completion: string
  completionRevision: string
  timeoutAt: Instant
  nextObservationAt: Instant | null
  notBefore: Instant
  minimumIntervalSeconds: SafeInteger
  observations: SafeInteger
  observationLimit: SafeInteger
  /** What the latest answered read of a followed BReg Proposal showed. */
  lastObservation?: LastObservation
  /** The operator's "Open the request" link for an eligible BReg Proposal or Casework review wait, when its connection configures one. */
  requestLink?: string
}

export type WorkResolution = 'source-confirmation-required' | 'recorded-reference'
/** `service`: the owning service confirmed the outcome. `person`: an operator recorded a reference and no service confirmed it. */
export type ResolvedBy = 'service' | 'person'
export interface FollowUpStatus {
  office: string
  work: string
  resolution: WorkResolution
  recordedAt: Instant
  resolvedAt: Instant | null
  /** Who closed the work, once it is closed. */
  resolvedBy?: ResolvedBy
  /** Original Casework request link when available for an open handover. */
  requestLink?: string
  /** Linked run that continues the original review after its deadline. */
  continuation?: RunId
  /** A late receipt requires the office to record the outcome and notice. */
  noticeRequired?: boolean
  /** The review request may still be open, because its withdrawal was never confirmed. Absent once the work is closed. */
  requestMayBeOpen?: boolean
}

/** Acceptance by Messaging does not establish delivery. */
/** `retry` is the notice of a correction that was not sent yet. `rejected` was not sent, and nothing sends it any more. */
export type ReminderState = 'unknown' | 'retry' | 'accepted' | 'rejected'
export interface ReminderStatus {
  step: string
  visit: SafeInteger
  state: ReminderState
  recordedAt: Instant
  /** Set when a person closed an `unknown` message for which Messaging holds no receipt. Nobody knows whether it arrived. */
  resolvedAt?: Instant
  resolvedBy?: 'person'
}

/** With `not-confirmed`, the request may still have arrived. With `still-unknown`, the payment service has the request and does not know how it ended, so money may have moved. `unavailable` says nothing about the request. */
export type ReceiptCheckResult = 'confirmed' | 'not-confirmed' | 'still-unknown' | 'unavailable'
/** What the lookup of an original receipt found. It never permits anything: offer a retry only when `retryAllowed` and `retryAuthorized` are true. */
export interface ReceiptCheck {
  result: ReceiptCheckResult
  /** True only with `unavailable`, when a later lookup meets the same cause and an administrator has to look at the connection or the service. */
  lasting: boolean
}

export interface RunInspection {
  run: RunStatus
  steps: ReadonlyArray<StepStatus>
  effects: ReadonlyArray<EffectStatus>
  waits: ReadonlyArray<WaitStatus>
  followUp?: FollowUpStatus
  reminders?: ReadonlyArray<ReminderStatus>
  recovery: RecoveryStatus
  /** Only in the answer of `reconcile`. */
  receiptCheck?: ReceiptCheck
}

export type RunListState =
  | 'running'
  | 'finished'
  | 'failed'
  | 'cancelled'
  | 'cancelled-after-effect'
  | 'expired'
  | 'attention'
  | 'cancel-requested'

/** Whose turn a followed BReg Proposal showed at its last answered read. */
export type ProposalTurn = 'party' | 'official' | 'nobody'

/** `admitted` gives the newest admission first. `deadline` gives the nearest time limit first, and only runs that have not ended. */
export type RunListOrder = 'admitted' | 'deadline'

/** Repeat the same filters and order with the returned cursor to read another page. All filters apply together. */
export interface RunListFilters {
  cursor?: string | null
  state?: RunListState | null
  attention?: boolean | null
  proposal?: string | null
  turn?: ProposalTurn | null
  outcome?: string | null
  office?: string | null
  unknownReminders?: boolean | null
  /** Runs with a correction notice that has not gone out yet. Requires inspection access. */
  retryReminders?: boolean | null
  /** Runs with a reminder or correction notice that was not sent. Use at most one of the three. Requires inspection access. */
  rejectedReminders?: boolean | null
  workflow?: string | null
  /** The whole reference of a case: 1 to 64 ASCII letters, digits and `. _ : / # -`. It is sent as a header and not in the address. For the operators of a workflow. */
  caseReference?: string | null
  /** A computed revision. Requires `workflow`. */
  workflowRevision?: string | null
  /** The step where the run is now. Requires `workflow`. */
  step?: string | null
  /** An exact failure code, or `none` for runs without one. */
  failureCode?: string | null
  /** Whether the result of the current step is unknown. */
  uncertain?: boolean | null
  /** Runs that have not ended, or that ended with an unknown result or an unconfirmed reminder. Requires inspection access. */
  current?: boolean | null
  /** Runs that wait now for an answer at their current step. Requires inspection access. */
  waiting?: boolean | null
  /** Runs that have not ended and whose limit is before this RFC 3339 time. */
  deadlineBefore?: string | null
  /** Waiting runs whose wait ends before this RFC 3339 time. Requires inspection access. */
  waitEndsBefore?: string | null
  /** Runs that ran out of time in the period from `ranOutAfter` until `ranOutBefore`, which it requires: `wait` for the limit of a wait, `case` for the limit of the case. Requires inspection access. */
  ranOut?: 'wait' | 'case' | null
  /** The step where the run was then. Requires `ranOut` and `workflow`. */
  ranOutStep?: string | null
  /** An RFC 3339 time. */
  ranOutAfter?: string | null
  /** An RFC 3339 time, at most 31 days after `ranOutAfter`. The period does not include it. */
  ranOutBefore?: string | null
  /** Runs with an open handover. With `office`, leaves out its stopped runs. Requires inspection access. */
  openWork?: boolean | null
  order?: RunListOrder | null
}

/** One stable page of runs the caller may read, in the requested order. */
export interface RunList { runs: ReadonlyArray<RunStatus>; nextCursor?: string }

/** What `counts` looks at. Without a value it covers every workflow that the caller may inspect, limits in the next 24 hours, waits that end in the next two days, and runs that ran out of time in the last seven days. */
export interface RunCountFilters {
  workflow?: string | null
  /** `deadlineSoon` counts limits before this RFC 3339 time. */
  deadlineBefore?: string | null
  /** `waiting.endingSoon` counts waits that end before this RFC 3339 time. */
  waitEndsBefore?: string | null
  /** The period of `ranOut`, as RFC 3339 times at most 31 days apart: both or none. */
  ranOutAfter?: string | null
  ranOutBefore?: string | null
}

/** Current runs with the same workflow, revision, step, state, failure code and doubt. `list` with `current: true` and these values returns them. */
export interface RunGroup {
  workflow: string
  workflowLabel: string | null
  workflowRevision: string
  step: string
  stepLabel: string | null
  state: RunListState
  /** Use `failureCode: 'none'` in `list` when this is null. */
  failureCode: string | null
  uncertain: boolean
  /** The configured name of the connection that the step calls. */
  connection: string | null
  count: SafeInteger
  earliestAdmittedAt: string
  latestAdmittedAt: string
  earliestStoppedAt: string | null
  latestStoppedAt: string | null
  /** Null for runs that have ended. */
  nearestDeadlineAt: string | null
  deadlineSoon: SafeInteger
  waiting: { count: SafeInteger; oldestStartedAt: string | null; endingSoon: SafeInteger }
}

/** Open handovers of one office in one workflow. `list` with `workflow`, `office` and `openWork: true` returns their runs. */
export interface OfficeWorkCount {
  workflow: string
  /** Null when the newest open work of the office cannot be read. */
  office: string | null
  officeLabel: string | null
  count: SafeInteger
  oldestRecordedAt: string
}

/** Runs, not visits, by the step where they were when they ran out of time. `list` with `ranOutStep`, `ranOut`, `ranOutAfter: from` and `ranOutBefore: to` returns them. */
export interface RanOutStep {
  workflow: string
  workflowLabel: string | null
  workflowRevision: string
  step: string
  stepLabel: string | null
  /** Includes runs that reached their limit with an unknown result. */
  byCaseLimit: SafeInteger
  byWaitLimit: SafeInteger
}

/** One run can be in `groups`, in `officeWork`, in `runsWithUnconfirmedReminder` and in `ranOut`, so do not add these numbers up. */
export interface RunCounts {
  observedAt: string
  scope: { workflows: ReadonlyArray<string> }
  /** More groups, offices or steps exist than the answer holds. It keeps stopped runs first and then the nearest time limit, the oldest office work, and the steps with the most runs. */
  truncated: boolean
  deadlineBefore: string
  waitEndsBefore: string
  groups: ReadonlyArray<RunGroup>
  officeWork: ReadonlyArray<OfficeWorkCount>
  /** Runs, not reminders. */
  runsWithUnconfirmedReminder: SafeInteger
  /** Among the runs still kept. The period does not include `to`. */
  ranOut: { from: string; to: string; steps: ReadonlyArray<RanOutStep> }
}

/** One thing that happened to a run. Accept a `kind` or `cause` that you do not know. */
export interface HistoryEntry {
  recordedAt: string
  kind: string
  step: string
  stepLabel: string | null
  /** Counts repeated calls, waits and corrections of the same step, from 1. */
  visit: SafeInteger | null
  /** The attempts of a call, or how often a wait read its service. */
  attempts: SafeInteger | null
  /** The next step, the action, the state, or what a check found. */
  result: string | null
  /** The label of the step in `result`, when `result` is the next step. */
  resultLabel?: string
  cause: string | null
  reasonCode: string | null
  operatorReference: string | null
}

/** One page of what happened to a run, oldest first. */
export interface RunHistory {
  runId: RunId
  workflow: string
  /** The revision that the run was admitted with, and keeps. */
  workflowRevision: string
  /** Whether the history begins with the start of the run. */
  complete: boolean
  items: ReadonlyArray<HistoryEntry>
  nextCursor?: string
}

/** The runtime accepted a same-command retry; the worker has not run it yet. */
export interface RetryScheduled { runId: RunId; status: 'retry-scheduled' }

export interface CoordinatorOutcome<T> { kind: 'complete'; value: T }
export type CoordinatorProtocolFailure = 'header-bounds' | 'media-type' | 'body' | 'problem' | 'status' | 'case-reference-unanswered' | 'protocol'

export class CoordinatorClientError extends Error {
  readonly kind: 'configuration' | 'invalid-request' | 'transport' | 'problem' | 'protocol'
  /**
   * Whether the call may have taken effect although this error was raised:
   * a timeout or broken exchange after sending, an unusable answer, or a
   * 5xx. When true for `start`, recover by sending the same workflow, revision, and input
   * again under the same idempotency key; a new key could admit a second
   * run. When true for `retrySame` or `cancel`, which take no key and are
   * never resent, read the run before asking again. False for a
   * configuration or request defect, a connection never established, and
   * every 4xx refusal.
   */
  readonly outcomeUnknown: boolean
  /**
   * The `family.reason` code of the RFC 9457 problem document the service
   * answered, such as `run.not-visible`, present only when `kind` is
   * `'problem'`. The service's title and detail are never copied.
   */
  readonly code?: string
  readonly status?: SafeInteger
  readonly transportKind?: string
  readonly protocolFailure?: CoordinatorProtocolFailure
}

export class CoordinatorClient {
  constructor(config: CoordinatorClientConfig)
  /**
   * Admit `{workflow, workflowRevision, input}` under the caller's key. Fresh
   * starts must match the active revision. Recover unknown admissions with the
   * original revision even after activation changes. An unknown outcome is resent with
   * the same key and body at most `maximumMutationRetries` times; a 4xx is never
   * resent. The key is scoped to the caller and the workflow, so the same key
   * under two workflows starts two runs, and an allowed workflow the deployment does
   * not serve is refused with 404 `workflow.not-served`, a known outcome never resent.
   */
  start(token: string, idempotencyKey: string, request: StartRunRequest): Promise<CoordinatorOutcome<RunStatus>>
  /** Discover the active typed contract under current start authority; starts no run. */
  workflow(token: string, workflow: string): Promise<CoordinatorOutcome<WorkflowContract>>
  status(token: string, runId: RunId): Promise<CoordinatorOutcome<RunStatus>>
  inspect(token: string, runId: RunId): Promise<CoordinatorOutcome<RunInspection>>
  /** What happened to a run, oldest entry first. `limit` is 1 to 100. Requires inspection access. Never permits an action. */
  history(token: string, runId: RunId, limit: SafeInteger, cursor?: string | null): Promise<CoordinatorOutcome<RunHistory>>
  /** Read the original operation's receipt and update recovery state. Never resubmits the operation. */
  reconcile(token: string, runId: RunId, reason: OperatorReason): Promise<CoordinatorOutcome<RunInspection>>
  /** Look up the original Messaging receipt for this waiting step and visit. Never sends a reminder. */
  reconcileReminder(token: string, runId: RunId, step: string, visit: SafeInteger, reason: OperatorReason): Promise<CoordinatorOutcome<RunInspection>>
  /** Close one unconfirmed message of an ended run with a reference. The service asks Messaging first: with a receipt the answer shows `accepted`. Without one the state stays `unknown` with `resolvedBy: 'person'`. */
  settleReminder(token: string, runId: RunId, step: string, visit: SafeInteger, operatorReference: string): Promise<CoordinatorOutcome<RunInspection>>
  /** Record an office's external settlement of a handover that accepts a recorded reference. */
  resolveFollowUp(token: string, runId: RunId, operatorReference: string): Promise<CoordinatorOutcome<RunInspection>>
  /** Ask the service that issued a handover's receipt to confirm the work. A refusal leaves the handover open. */
  confirmFollowUp(token: string, runId: RunId, reasonCode: SourceConfirmationReason): Promise<CoordinatorOutcome<RunInspection>>
  /** Authorize a linked run for a late decision. Returns that run's status. */
  acceptLateDecision(token: string, runId: RunId, operatorReference: string): Promise<CoordinatorOutcome<RunStatus>>
  /** Record distinct external references for the late outcome and notice receipt. */
  resolveLateDecision(token: string, runId: RunId, outcomeReference: string, noticeReference: string): Promise<CoordinatorOutcome<RunInspection>>
  /** Count the runs that need somebody, in the workflows that the caller operates. */
  counts(token: string, query?: RunCountFilters | null): Promise<CoordinatorOutcome<RunCounts>>
  /**
   * Read one stable page of caller-visible runs. Pass `nextCursor` unchanged
   * with the same caller, filters and order. `attention: true` selects the effective states
   * `attention` and `failed`. `proposal` selects runs waiting on that BReg
   * Proposal; `turn` selects runs whose Proposal wait last showed that turn.
   * `outcome` selects runs that finished with that workflow outcome, matched
   * exactly; it is 1 to 64 letters, digits, hyphens or underscores, checked
   * before sending. `office` selects the runs that office must act on: open
   * handovers, even on closed runs, and stopped runs. `unknownReminders: true` selects runs with at least one
   * unconfirmed reminder submission. Both filters require inspection access.
   */
  list(token: string, limit: SafeInteger, filters?: RunListFilters | null): Promise<CoordinatorOutcome<RunList>>
  /**
   * Schedule the run's saved command again, unchanged, when its inspection
   * allows a retry. Takes no idempotency key, so it is sent exactly once.
   * `reason` is checked before sending (`operatorReference` is required with `'other'`).
   */
  retrySame(token: string, runId: RunId, reason: OperatorReason): Promise<CoordinatorOutcome<RetryScheduled>>
  /**
   * Schedule the saved command only when the current step and generation
   * still match `expected`. Sent exactly once and takes no idempotency key.
   */
  retrySameIf(token: string, runId: RunId, reason: OperatorReason, expected: ExpectedRetry): Promise<CoordinatorOutcome<RetryScheduled>>
  /**
   * Stop further progression. Never undoes a product effect. Takes no
   * idempotency key, so it is sent exactly once. `reason` is checked before
   * sending (`operatorReference` is required with `'other'`).
   */
  cancel(token: string, runId: RunId, reason: OperatorReason): Promise<CoordinatorOutcome<RunStatus>>
  /**
   * Cancel only when the current step, its generation and the hold of the run
   * still match `expected`. Sent exactly once and takes no idempotency key.
   */
  cancelIf(token: string, runId: RunId, reason: OperatorReason, expected: ExpectedCancel): Promise<CoordinatorOutcome<RunStatus>>
}
