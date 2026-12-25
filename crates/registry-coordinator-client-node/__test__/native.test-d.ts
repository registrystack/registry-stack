import { CoordinatorClient } from '../index'
import type {
  CoordinatorOutcome,
  ExpectedCancel,
  ExpectedRetry,
  RetryScheduled,
  RunInspection,
  RunList,
  RunStatus,
  WorkflowContract,
} from '../client'

const client = new CoordinatorClient({
  baseUrl: 'https://coordinator.example.invalid/',
  attemptTimeoutMilliseconds: 5_000,
})

declare const contract: WorkflowContract
// @ts-expect-error a workflow contract carries no review policy
void contract.reviewPolicy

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
void open
const attention: Promise<CoordinatorOutcome<RunList>> = client.list(
  'header.payload.signature', 20, { cursor: 'opaque', state: 'attention', attention: true },
)
const followed: Promise<CoordinatorOutcome<RunList>> = client.list(
  'header.payload.signature', 20, { proposal: '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d', turn: 'official' },
)
const finished: Promise<CoordinatorOutcome<RunList>> = client.list(
  'header.payload.signature', 20, { state: 'finished', outcome: 'applied' },
)
const retried: Promise<CoordinatorOutcome<RetryScheduled>> = client.retrySame(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
  { reasonCode: 'receiver-recovered' },
)
const expected: ExpectedRetry = { step: 'read-record', generation: 1 }
const namedRetry: ExpectedRetry = { ...expected, code: 'caller-changed' }
const conditionalRetry: Promise<CoordinatorOutcome<RetryScheduled>> = client.retrySameIf(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
  { reasonCode: 'receiver-recovered' },
  expected,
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
declare const inspection: RunInspection
const retryAuthorized: boolean | undefined = inspection.recovery.retryAuthorized
void [started, status, inspected, reconciled, listed, attention, followed, finished, retried, namedRetry, conditionalRetry, cancelled, conditionalCancel, retryAuthorized]

// @ts-expect-error Coordinator start requires a caller-selected idempotency key.
client.start('header.payload.signature', { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: {} })
const once = new CoordinatorClient({ baseUrl: 'https://coordinator.example.invalid/', maximumMutationRetries: 0 })
void once
// @ts-expect-error The retry count is a number, never a string.
new CoordinatorClient({ baseUrl: 'https://coordinator.example.invalid/', maximumMutationRetries: '2' })
// @ts-expect-error Operator routes belong to coordinatorctl, not the client.
client.doctor('header.payload.signature')
