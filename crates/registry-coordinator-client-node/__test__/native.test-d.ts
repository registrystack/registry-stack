import { CoordinatorClient } from '../index'
import type {
  CoordinatorOutcome,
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
const listed: Promise<CoordinatorOutcome<RunList>> = client.list('header.payload.signature', 20)
const attention: Promise<CoordinatorOutcome<RunList>> = client.list(
  'header.payload.signature', 20, 'opaque', 'attention', true,
)
const followed: Promise<CoordinatorOutcome<RunList>> = client.list(
  'header.payload.signature', 20, null, null, null, '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d', 'official',
)
const finished: Promise<CoordinatorOutcome<RunList>> = client.list(
  'header.payload.signature', 20, null, 'finished', null, null, null, 'applied',
)
const retried: Promise<CoordinatorOutcome<RetryScheduled>> = client.retrySame(
  'header.payload.signature',
  '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d',
  { reasonCode: 'receiver-recovered' },
)
const expected: ExpectedRetry = { step: 'read-record', generation: 1 }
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
declare const inspection: RunInspection
const retryAuthorized: boolean | undefined = inspection.recovery.retryAuthorized
void [started, status, inspected, reconciled, listed, attention, followed, finished, retried, conditionalRetry, cancelled, retryAuthorized]

// @ts-expect-error Coordinator start requires a caller-selected idempotency key.
client.start('header.payload.signature', { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: {} })
const once = new CoordinatorClient({ baseUrl: 'https://coordinator.example.invalid/', maximumMutationRetries: 0 })
void once
// @ts-expect-error The retry count is a number, never a string.
new CoordinatorClient({ baseUrl: 'https://coordinator.example.invalid/', maximumMutationRetries: '2' })
// @ts-expect-error Operator routes belong to coordinatorctl, not the client.
client.doctor('header.payload.signature')
