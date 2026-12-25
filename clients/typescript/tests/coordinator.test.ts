import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  Client as Coordinator,
  type Operations,
  type Schema_Erased,
  type Schema_Retention,
  type Schema_RetentionPreview,
  type Schema_RetentionResult,
} from '../generated/coordinator.ts'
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

for (const result of ['pending', 'terminal', 'dropped', 'unavailable']) {
  test(`Coordinator collection checkout makes one unkeyed read: ${result}`, async () => {
    const body = { billId: '00000000-0000-4000-8000-000000000002', billVersion: 1 }
    const answer = { ...body, collectionId: '00000000-0000-4000-8000-000000000003' }
    const destination = 'http://127.0.0.1:8099/pay/00000000-0000-4000-8000-000000000004'
    const calls: unknown[] = []
    const client = new Coordinator(new Transport({
      baseUrl: 'https://coordinator.example',
      token: () => 'fixture',
      fetch: async (input, init, operation) => {
        calls.push({
          url: String(input), method: init?.method, mutating: operation?.mutating,
          key: new Headers(init?.headers).get('idempotency-key'),
          body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
        })
        if (result === 'dropped') throw new TypeError('connection closed')
        if (result === 'unavailable') return new Response(null, { status: 503 })
        return Response.json(result === 'pending' ? { ...answer, destination } : answer)
      },
    }))
    const request = client.call('collectionCheckout', { path: { runId }, body })
    if (result === 'dropped' || result === 'unavailable') {
      await assert.rejects(request, { name: 'RegistryError', kind: 'unreachable', outcomeUnknown: false })
    } else {
      assert.deepEqual((await request).data, result === 'pending' ? { ...answer, destination } : answer)
    }
    assert.deepEqual(calls, [{
      url: `https://coordinator.example/v1/runs/${runId}/collection-checkout`,
      method: 'POST', mutating: false, key: null, body,
    }])
  })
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

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false
type Assert<T extends true> = T
type _ErasedPreserved = Assert<Equal<Schema_Erased, { erased: number }>>
type _RetentionRequest = Assert<Equal<Schema_Retention, { before: string; limit: number; dryRun?: boolean }>>
type _RetentionPreview = Assert<Equal<Schema_RetentionPreview, { dryRun: true; eligible: number }>>
type _RetentionResult = Assert<Equal<Schema_RetentionResult, Schema_Erased | Schema_RetentionPreview>>
type _RetentionOutput = Assert<Equal<Operations['retainTerminal']['output'], Schema_RetentionResult>>

const _oldRetentionBody: Schema_Retention = { before: '2026-07-01T00:00:00Z', limit: 10 }
const _falseRetentionBody: Schema_Retention = { before: '2026-07-01T00:00:00Z', limit: 10, dryRun: false }
const _previewRetentionBody: Schema_Retention = { before: '2026-07-01T00:00:00Z', limit: 10, dryRun: true }
// @ts-expect-error dryRun must be a non-null boolean
const _nullDryRun: Schema_Retention = { before: '2026-07-01T00:00:00Z', limit: 10, dryRun: null }
// @ts-expect-error dryRun must be a boolean
const _stringDryRun: Schema_Retention = { before: '2026-07-01T00:00:00Z', limit: 10, dryRun: 'true' }
void [_oldRetentionBody, _falseRetentionBody, _previewRetentionBody, _nullDryRun, _stringDryRun]

test('Coordinator retainTerminal keeps POST mutating semantics and accepts erase or preview responses only', async () => {
  const cutoff = '2026-07-01T00:00:00Z'

  const valid: Array<{
    name: string
    body: Schema_Retention
    response: unknown
    expected: { kind: 'erased'; count: number } | { kind: 'preview'; count: number }
  }> = [
    {
      name: 'old request without dryRun accepts erased zero',
      body: { before: cutoff, limit: 10 },
      response: { erased: 0 },
      expected: { kind: 'erased', count: 0 },
    },
    {
      name: 'old request without dryRun accepts erased positive',
      body: { before: cutoff, limit: 10 },
      response: { erased: 3 },
      expected: { kind: 'erased', count: 3 },
    },
    {
      name: 'explicit dryRun false accepts erased response',
      body: { before: cutoff, limit: 10, dryRun: false },
      response: { erased: 2 },
      expected: { kind: 'erased', count: 2 },
    },
    {
      name: 'dryRun true accepts preview zero',
      body: { before: cutoff, limit: 10, dryRun: true },
      response: { dryRun: true, eligible: 0 },
      expected: { kind: 'preview', count: 0 },
    },
    {
      name: 'dryRun true accepts preview positive',
      body: { before: cutoff, limit: 10, dryRun: true },
      response: { dryRun: true, eligible: 4 },
      expected: { kind: 'preview', count: 4 },
    },
  ]

  for (const entry of valid) {
    let requests = 0
    let seenMethod: string | undefined
    let seenUrl: string | undefined
    let seenBody: unknown
    let seenMutating: boolean | undefined
    const client = new Coordinator(new Transport({
      baseUrl: 'https://coordinator.example',
      token: () => 'fixture',
      fetch: async (input, init, operation) => {
        requests++
        seenUrl = String(input)
        seenMethod = init?.method
        seenBody = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined
        seenMutating = operation?.mutating
        return Response.json(entry.response)
      },
    }))
    const answer = await client.call('retainTerminal', { body: entry.body })
    assert.equal(requests, 1, entry.name)
    assert.equal(seenMethod, 'POST', entry.name)
    assert.equal(seenUrl, 'https://coordinator.example/v1/retention', entry.name)
    assert.deepEqual(seenBody, entry.body, entry.name)
    assert.equal(seenMutating, true, entry.name)
    if ('dryRun' in answer.data) {
      assert.equal(answer.data.dryRun, true, entry.name)
      assert.deepEqual(entry.expected, { kind: 'preview', count: answer.data.eligible }, entry.name)
    } else {
      assert.deepEqual(entry.expected, { kind: 'erased', count: answer.data.erased }, entry.name)
    }
  }

  let unavailableRequests = 0
  const unavailableClient = new Coordinator(new Transport({
    baseUrl: 'https://coordinator.example',
    token: () => 'fixture',
    fetch: async (_input, _init, operation) => {
      unavailableRequests++
      assert.equal(operation?.mutating, true)
      return new Response(null, { status: 503 })
    },
  }))
  await assert.rejects(
    unavailableClient.call('retainTerminal', { body: { before: cutoff, limit: 10, dryRun: true } }),
    { name: 'RegistryError', kind: 'unreachable', status: 503, outcomeUnknown: true },
  )
  assert.equal(unavailableRequests, 1, 'retainTerminal must remain non-retrying mutating POST')

  const invalid: Array<[string, unknown]> = [
    ['mixed both positive', { dryRun: true, eligible: 2, erased: 2 }],
    ['mixed both zero', { dryRun: true, eligible: 0, erased: 0 }],
    ['mixed preview with invalid erased', { dryRun: true, eligible: 2, erased: 'bad' }],
    ['mixed dryRun true and erased', { dryRun: true, erased: 2 }],
    ['mixed dryRun false and erased', { dryRun: false, erased: 2 }],
    ['mixed eligible and erased', { eligible: 2, erased: 2 }],
    ['preview with dryRun false', { dryRun: false, eligible: 2 }],
    ['preview with dryRun string', { dryRun: 'true', eligible: 2 }],
    ['preview missing eligible', { dryRun: true }],
    ['preview missing dryRun', { eligible: 2 }],
    ['preview negative eligible', { dryRun: true, eligible: -1 }],
    ['preview float eligible', { dryRun: true, eligible: 1.5 }],
    ['erased negative', { erased: -1 }],
    ['erased float', { erased: 1.5 }],
    ['empty object', {}],
  ]

  for (const [name, document] of invalid) {
    const fixture = clientFor(document)
    await assert.rejects(
      fixture.client.call('retainTerminal', { body: { before: cutoff, limit: 10 } }),
      { name: 'RegistryError', reason: 'schema', status: 200 },
      `retainTerminal accepted ${name}`,
    )
    assert.equal(fixture.requests(), 1, `retainTerminal replayed ${name}`)
  }
})

test('Generated Coordinator TypeScript contract exposes optional dryRun, preserved Erased, and preview union', () => {
  const source = readFileSync(new URL('../generated/coordinator.ts', import.meta.url), 'utf8')
  assert.match(
    source,
    /^export type Schema_Erased = \(\{ "erased": \(number\) \}\)$/m,
    'Schema_Erased type must stay preserved',
  )
  assert.match(
    source,
    /^export type Schema_Retention = \(\{ "before": \(string\); "dryRun"\?: \(boolean\); "limit": \(number\) \}\)$/m,
    'Schema_Retention must expose optional non-null boolean dryRun',
  )
  assert.match(
    source,
    /^export type Schema_RetentionPreview = \(\{ "dryRun": true; "eligible": \(number\) \}\)$/m,
    'Schema_RetentionPreview must expose dryRun: true and eligible: number',
  )
  assert.match(
    source,
    /^export type Schema_RetentionResult = \(Schema_Erased \| Schema_RetentionPreview\)$/m,
    'Schema_RetentionResult must union Schema_Erased and Schema_RetentionPreview',
  )
  assert.match(
    source,
    /^  "retainTerminal": \{ input: CallOptions & \(\{ body: Schema_Retention \}\) & \{ accept\?: "application\/json" \| "\*\/\*" \}; required: true; output: Schema_RetentionResult \}$/m,
    'Operations.retainTerminal must accept Schema_Retention and return Schema_RetentionResult',
  )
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

test('Coordinator refuses a retry confirmation that JSON would drop before sending', async () => {
  let sent = 0
  const client = new Coordinator(new Transport({
    baseUrl: 'https://coordinator.example',
    token: () => 'fixture',
    fetch: async () => {
      sent += 1
      return Response.json({ runId, status: 'retry-scheduled' })
    },
  }))
  const inherited = Object.assign(Object.create({ expected: { step: 'notify', generation: 3 } }),
    { reasonCode: 'receiver-recovered' })
  for (const body of [{ reasonCode: 'receiver-recovered', expected: undefined }, inherited]) {
    await assert.rejects(client.call('retrySame', { path: { runId }, body }),
      { name: 'TypeError', message: 'Request body field expected has no JSON value. Omit it or give it a value' })
  }
  assert.equal(sent, 0)
  await client.call('retrySame', { path: { runId }, body: { reasonCode: 'receiver-recovered' } })
  assert.equal(sent, 1)
})

test('Coordinator refuses a cancel confirmation that JSON would drop before sending', async () => {
  let sent = 0
  const client = new Coordinator(new Transport({
    baseUrl: 'https://coordinator.example',
    token: () => 'fixture',
    fetch: async () => {
      sent += 1
      return Response.json(status())
    },
  }))
  const inherited = Object.assign(Object.create({ expected: { step: 'notify', generation: 3, held: true } }),
    { reasonCode: 'request-withdrawn' })
  for (const body of [{ reasonCode: 'request-withdrawn', expected: undefined }, inherited]) {
    await assert.rejects(client.call('cancelRun', { path: { runId }, body }),
      { name: 'TypeError', message: 'Request body field expected has no JSON value. Omit it or give it a value' })
  }
  assert.equal(sent, 0)
  await client.call('cancelRun', { path: { runId }, body: { reasonCode: 'request-withdrawn' } })
  assert.equal(sent, 1)
})
