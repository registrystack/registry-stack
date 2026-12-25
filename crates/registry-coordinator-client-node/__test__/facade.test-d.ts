import {
  CoordinatorClient,
  CoordinatorClientError,
  type CoordinatorOutcome,
  type ExpectedCancel,
  type ExpectedRetry,
  type FollowUpStatus,
  type ReminderState,
  type ReminderStatus,
  type RetryScheduled,
  type RunInspection,
  type RunCounts,
  type RunHistory,
  type RunList,
  type RunStatus,
  type RetryBlockReason,
  type StepStatus,
  type WaitStatus,
  type WorkflowContract,
  type WorkResolution,
} from '../client'

const client = new CoordinatorClient({
  baseUrl: 'https://coordinator.example.invalid/',
  attemptTimeoutMilliseconds: 5_000,
})

const started: Promise<CoordinatorOutcome<RunStatus>> = client.start(
  'header.payload.signature',
  'admission-42',
  { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: { caseId: 'case-42' } },
)
const status: Promise<CoordinatorOutcome<RunStatus>> = client.status(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
)
const inspected: Promise<CoordinatorOutcome<RunInspection>> = client.inspect(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
)
const reconciled: Promise<CoordinatorOutcome<RunInspection>> = client.reconcile(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
  { reasonCode: 'response-lost', operatorReference: 'OPS-4821' },
)
const parentRunId = '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d'
const confirmed: Promise<CoordinatorOutcome<RunInspection>> = client.reconcileReminder(
  'token', parentRunId, 'await-review', 2, { reasonCode: 'response-lost' },
)
const resolved: Promise<CoordinatorOutcome<RunInspection>> = client.resolveFollowUp('token', parentRunId, 'OPS-1')
const sourced: Promise<CoordinatorOutcome<RunInspection>> = client.confirmFollowUp('token', parentRunId, 'incident')
// @ts-expect-error a reason that needs a reference cannot ask the source
client.confirmFollowUp('token', parentRunId, 'other')
const linked: Promise<CoordinatorOutcome<RunStatus>> = client.acceptLateDecision('token', parentRunId, 'OPS-2')
const recorded: Promise<CoordinatorOutcome<RunInspection>> = client.resolveLateDecision('token', parentRunId, 'OPS-3', 'OPS-4')
// @ts-expect-error the visit must be a number
client.reconcileReminder('token', parentRunId, 'await-review', '2', { reasonCode: 'incident' })
// @ts-expect-error both the outcome and notice references are required
client.resolveLateDecision('token', parentRunId, 'OPS-3')
const listed: Promise<CoordinatorOutcome<RunList>> = client.list('header.payload.signature', 20)
const unconfirmed: Promise<CoordinatorOutcome<RunList>> = client.list(
  'token', 20, { office: 'permits', unknownReminders: true },
)
// @ts-expect-error the unconfirmed reminder filter is a boolean
client.list('token', 20, { unknownReminders: 'unknown' })
void [confirmed, resolved, sourced, linked, recorded, unconfirmed]
const open: Promise<CoordinatorOutcome<RunList>> = client.list(
  'header.payload.signature', 20, { office: 'permits' },
)
// @ts-expect-error an office filter is a single name
client.list('token', 20, { office: ['permits'] })
const late: Promise<CoordinatorOutcome<RunList>> = client.list(
  'token', 20, { workflow: 'permit', step: 'await-review', current: true, order: 'deadline' },
)
const overdue: Promise<CoordinatorOutcome<RunList>> = client.list('token', 20, {
  workflow: 'permit', ranOut: 'wait', ranOutStep: 'await-review', ranOutAfter: '2026-10-01T12:00:00Z', ranOutBefore: '2026-10-08T12:00:00Z',
})
// @ts-expect-error what a run ran out of is a closed set
client.list('token', 20, { ranOut: true })
// @ts-expect-error the order is a closed set
client.list('token', 20, { order: 'newest' })
const counted: Promise<CoordinatorOutcome<RunCounts>> = client.counts('token', { workflow: 'permit' })
// @ts-expect-error counts take no step
client.counts('token', { step: 'await-review' })
void [late, overdue, counted]
const past: Promise<CoordinatorOutcome<RunHistory>> = client.history(
  'token', '00000000-0000-4000-8000-000000000001', 20, null,
)
// @ts-expect-error a page has a size
client.history('token', '00000000-0000-4000-8000-000000000001')
void [past]
declare const inspection: RunInspection
const handover: FollowUpStatus | undefined = inspection.followUp
const resolution: WorkResolution | undefined = handover?.resolution
const resolvedAt: string | null | undefined = handover?.resolvedAt
const resolvedBy: 'service' | 'person' | undefined = handover?.resolvedBy
const originalRequest: string | undefined = handover?.requestLink
const continuation: string | undefined = handover?.continuation
const noticeRequired: boolean | undefined = handover?.noticeRequired
const requestMayBeOpen: boolean | undefined = handover?.requestMayBeOpen
const unlinked: FollowUpStatus = {
  office: 'permits', work: 'Check the review', resolution: 'source-confirmation-required',
  recordedAt: '2026-10-10T02:00:00Z', resolvedAt: null,
}
const reminders: ReadonlyArray<ReminderStatus> | undefined = inspection.reminders
const state: ReminderState | undefined = reminders?.[0]?.state
void [open, resolution, resolvedAt, resolvedBy, originalRequest, continuation, noticeRequired, requestMayBeOpen, unlinked, state]
const attention: Promise<CoordinatorOutcome<RunList>> = client.list(
  'header.payload.signature', 20, { cursor: 'opaque', state: 'attention', attention: true },
)
const followed: Promise<CoordinatorOutcome<RunList>> = client.list(
  'header.payload.signature', 20, { proposal: '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d', turn: 'official' },
)
const retried: Promise<CoordinatorOutcome<RetryScheduled>> = client.retrySame(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
  { reasonCode: 'receiver-recovered' },
)
const expectedRetry: ExpectedRetry = { step: 'read-record', generation: 1 }
const namedRetry: ExpectedRetry = { ...expectedRetry, code: 'caller-changed' }
const conditionalRetry: Promise<CoordinatorOutcome<RetryScheduled>> = client.retrySameIf(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
  { reasonCode: 'receiver-recovered' },
  expectedRetry,
)
const cancelled: Promise<CoordinatorOutcome<RunStatus>> = client.cancel(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
  { reasonCode: 'request-withdrawn', operatorReference: 'INC-1042' },
)
const expectedCancel: ExpectedCancel = { step: 'read-record', generation: 1, held: false, checked: 'receiver' }
const conditionalCancel: Promise<CoordinatorOutcome<RunStatus>> = client.cancelIf(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
  { reasonCode: 'request-withdrawn' },
  expectedCancel,
)
void [started, status, inspected, reconciled, listed, attention, followed, retried, namedRetry, conditionalRetry, cancelled, conditionalCancel]

declare const run: RunStatus
declare const step: StepStatus
const runFailurePath: string | null | undefined = run.failurePath
const runStepLabel: string | null | undefined = run.stepLabel
const stepFailurePath: string | null | undefined = step.failurePath
void [runFailurePath, runStepLabel, stepFailurePath]
const heldOn: string | undefined = step.holdDetail?.date
const inForce: string[] | undefined = step.holdDetail?.recordIds
void [heldOn, inForce]

declare const wait: WaitStatus
const turn: string | undefined = wait.lastObservation?.turn
const submissionVersion: number | undefined = wait.lastObservation?.submissionVersion
const requestLink: string | undefined = wait.requestLink
const mutationUncertain: RetryBlockReason = 'mutation-uncertain'
const nextAction: 'reconcile' | undefined = inspection.recovery.nextAction
const noAction: RunInspection['recovery'] = { retryAllowed: false, reason: mutationUncertain }
// @ts-expect-error an uncertain linked write cannot be resubmitted
const retry: RunInspection['recovery'] = { ...noAction, nextAction: 'retry-same' }
void [turn, submissionVersion, requestLink, mutationUncertain, nextAction, noAction, retry]
const retryAuthorized: boolean | undefined = inspection.recovery.retryAuthorized
void retryAuthorized
// @ts-expect-error a turn filter is one of party, official or nobody
client.list('header.payload.signature', 20, { turn: 'someone' })
// @ts-expect-error an outcome filter is a name, not a list of names
client.list('header.payload.signature', 20, { outcome: ['applied'] })

declare const error: CoordinatorClientError
if (error.kind === 'problem') {
  const code: string | undefined = error.code
  void code
}

// @ts-expect-error Coordinator start requires a caller-selected idempotency key.
client.start('header.payload.signature', { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: {} })
const once = new CoordinatorClient({ baseUrl: 'https://coordinator.example.invalid/', maximumMutationRetries: 0 })
void once
// @ts-expect-error The retry count is a number, never a string.
new CoordinatorClient({ baseUrl: 'https://coordinator.example.invalid/', maximumMutationRetries: '2' })
// @ts-expect-error null is a value, not omission, for configuration members.
new CoordinatorClient({ baseUrl: 'https://coordinator.example.invalid/', attemptTimeoutMilliseconds: null })
// @ts-expect-error trusted roots are PEM text, not binary data.
new CoordinatorClient({ baseUrl: 'https://coordinator.example.invalid/', trustedRootCertificates: Buffer.from('not PEM text') })

const workflow: Promise<CoordinatorOutcome<WorkflowContract>> = client.workflow('token', 'decision-follow-up')
declare const contract: WorkflowContract
// @ts-expect-error a workflow contract carries no review policy
void contract.reviewPolicy
// @ts-expect-error a new admission always pins the computed workflow revision
client.start('token', 'key', { workflow: 'decision-follow-up', input: {} })
void workflow
