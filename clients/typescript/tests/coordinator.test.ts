import assert from 'node:assert/strict'
import test from 'node:test'
import { Client as Coordinator } from '../generated/coordinator.ts'
import { Transport } from '../core.ts'

const runId = '00000000-0000-4000-8000-000000000001'
const workflowRevision = 'sha256:' + '0'.repeat(64)

function status(): Record<string, unknown> {
  return {
    runId,
    workflow: 'notice',
    workflowRevision,
    bindingDigest: 'sha256:binding',
    step: 'notify',
    state: 'running',
    outcome: null,
    output: null,
    failureCode: null,
    failurePath: null,
    admittedAt: '2026-10-10T12:00:00Z',
    deadlineAt: '2026-10-10T12:05:00Z',
    nextDueAt: null,
    uncertain: false,
    restoreReviewRequired: false,
    cancelRequested: false,
    authoredCancelRequested: false,
  }
}

function inspection(run = status(), recovery: Record<string, unknown> = { retryAllowed: true, reason: null }) {
  return { run, steps: [], effects: [], waits: [], recovery }
}

type Call = {
  name: string
  response: (run: ReturnType<typeof status>) => unknown
  send: (client: Coordinator) => Promise<unknown>
}

const runCalls: Call[] = [
  {
    name: 'list',
    response: run => ({ runs: [run] }),
    send: client => client.call('listRuns'),
  },
  {
    name: 'start',
    response: run => run,
    send: client => client.call('startRun', {
      idempotencyKey: 'terminal-evidence-test',
      body: { workflow: 'notice', workflowRevision, input: {} },
    }),
  },
  {
    name: 'status',
    response: run => run,
    send: client => client.call('runStatus', { path: { runId } }),
  },
  {
    name: 'cancel',
    response: run => run,
    send: client => client.call('cancelRun', {
      path: { runId }, body: { reasonCode: 'request-withdrawn' },
    }),
  },
  {
    name: 'inspect',
    response: run => inspection(run),
    send: client => client.call('inspectRun', { path: { runId } }),
  },
  {
    name: 'reconcile',
    response: run => inspection(run),
    send: client => client.call('reconcileRun', {
      path: { runId }, body: { reasonCode: 'response-lost' },
    }),
  },
]

function clientFor(document: unknown) {
  let requests = 0
  const client = new Coordinator(new Transport({
    baseUrl: 'https://coordinator.example',
    token: () => 'fixture',
    fetch: async () => {
      requests++
      return Response.json(document)
    },
  }))
  return { client, requests: () => requests }
}

test('Coordinator run responses require terminal evidence consistently without replay', async () => {
  const valid = [
    status(),
    { ...status(), state: 'finished', outcome: 'sent' },
    { ...status(), state: 'finished', outcome: 'sent', output: { messageId: 'one' } },
    { ...status(), state: 'attention', restoreReviewRequired: true, outcome: 'sent' },
  ]
  const invalid = [
    { ...status(), state: 'finished', outcome: undefined },
    { ...status(), state: 'finished', outcome: null },
    { ...status(), state: 'running', outcome: 'outcome-canary' },
    { ...status(), state: 'running', output: { value: 'output-canary' } },
    { ...status(), state: 'attention', outcome: 'outcome-canary' },
  ]

  for (const call of runCalls) {
    for (const run of valid) {
      const fixture = clientFor(call.response(run))
      await call.send(fixture.client)
      assert.equal(fixture.requests(), 1, `${call.name} replayed a valid response`)
    }
    for (const run of invalid) {
      const fixture = clientFor(call.response(run))
      await assert.rejects(call.send(fixture.client), {
        name: 'RegistryError', reason: 'schema', status: 200,
      }, `${call.name} accepted inconsistent terminal evidence`)
      assert.equal(fixture.requests(), 1, `${call.name} replayed an invalid response`)
    }
  }
})

test('Coordinator inspection requires exactly one recovery decision without replay', async () => {
  const reasons = [
    'not-recoverable',
    'deadline-reached',
    'receipt-expired',
    'binding-changed',
    'other-binding-live',
    'snapshot-incompatible',
    'cancelled',
    'restore-hold',
    'restore-review-required',
    'payload-erased',
    'evaluation-uncertain',
    'mutation-uncertain',
  ]
  const calls = runCalls.filter(call => call.name === 'inspect' || call.name === 'reconcile')
  const valid = [
    { retryAllowed: true },
    { retryAllowed: true, reason: null },
    { retryAllowed: true, retryAuthorized: false },
    { retryAllowed: false, retryAuthorized: true, reason: 'not-recoverable' },
    ...reasons.map(reason => ({ retryAllowed: false, reason })),
  ]
  const invalid = [
    { retryAllowed: true, retryAuthorized: null },
    { retryAllowed: true, retryAuthorized: 'true' },
    { retryAllowed: false },
    { retryAllowed: false, reason: null },
    { retryAllowed: true, reason: 'not-recoverable' },
    { retryAllowed: false, reason: 'unknown-reason-canary' },
  ]

  for (const call of calls) {
    for (const recovery of valid) {
      const fixture = clientFor(inspection(status(), recovery))
      await call.send(fixture.client)
      assert.equal(fixture.requests(), 1, `${call.name} replayed a valid response`)
    }
    for (const recovery of invalid) {
      const fixture = clientFor(inspection(status(), recovery))
      await assert.rejects(call.send(fixture.client), {
        name: 'RegistryError', reason: 'schema', status: 200,
      }, `${call.name} accepted an inconsistent recovery decision`)
      assert.equal(fixture.requests(), 1, `${call.name} replayed an invalid response`)
    }
  }
})

test('Coordinator confirms the inspected job in a single retry request', async () => {
  const requests: unknown[] = []
  const client = new Coordinator(new Transport({
    baseUrl: 'https://coordinator.example',
    token: () => 'fixture',
    fetch: async (url, init) => {
      assert.equal(new URL(String(url)).pathname, '/v1/runs/' + runId + '/retry-same')
      requests.push(JSON.parse(String(init?.body)))
      return Response.json({ runId, status: 'retry-scheduled' })
    },
  }))
  const expected = { step: 'notify', generation: 3 }
  await client.call('retrySame', {
    path: { runId }, body: { reasonCode: 'receiver-recovered', expected },
  })
  assert.deepEqual(requests, [{ reasonCode: 'receiver-recovered', expected }])
})
