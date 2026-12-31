import assert from 'node:assert/strict'
import test from 'node:test'
import { Transport } from '../core.ts'
import { Client } from '../generated/flow.ts'
import { createRegistryClient } from '../generated/services/breg-facility-all-products.ts'

const run = '0192c3a4-5b6c-7d8e-9f01-23456789abcd'
const status = {
  run, revision: 1, version: '1', state: 'waiting', statusLink: '/v1/runs/' + run, admittedAt: '2026-01-01T00:00:00Z',
}

test('Flow starts a run under the key the caller gives, and reads it back', async () => {
  const input = { application: 'fixture' }
  const client = new Client(new Transport({
    baseUrl: 'https://flow.example', token: () => 'fixture',
    fetch: async (url, init) => {
      const headers = new Headers(init?.headers)
      assert.equal(headers.get('authorization'), 'Bearer fixture')
      switch (init?.method + ' ' + new URL(String(url)).pathname) {
        case 'POST /v1/flows/permit-renewal/runs':
          assert.equal(headers.get('idempotency-key'), 'application-1')
          assert.deepEqual(JSON.parse(String(init?.body)), input)
          return Response.json({ run, version: '1', receipt: run, statusLink: status.statusLink }, { status: 202 })
        case 'GET /v1/runs/' + run:
          assert.equal(headers.has('idempotency-key'), false)
          return Response.json({ ...status, output: { decision: 'approved' } })
        default: return assert.fail('Unexpected route ' + url)
      }
    },
  }))
  const started = await client.call('startRun',
    { path: { flow: 'permit-renewal' }, body: input, idempotencyKey: 'application-1' })
  assert.equal(started.data.run, run)
  assert.equal(started.idempotencyKey, 'application-1')
  const { data } = await client.call('getRun', { path: { run } })
  assert.equal(data.revision, 1)
  assert.deepEqual(data.output, { decision: 'approved' })
})

test('a server read without a person proof requires the full status', async () => {
  const own = { run, flow: 'permit-renewal', version: '1', state: status.state,
    admittedAt: status.admittedAt, statusLink: status.statusLink }
  const client = new Client(new Transport({
    baseUrl: 'https://flow.example', token: () => 'fixture',
    fetch: async () => Response.json(own),
  }))
  await assert.rejects(client.call('getRun', { path: { run } }), { kind: 'unexpected', reason: 'schema' })
  const { data } = await client.call('getRun', { path: { run }, headers: { 'Txn-Token': 'proof' } })
  assert.equal('flow' in data && data.flow, own.flow)
})

test('Flow keeps the refusal of a start without its person, and its trace', async () => {
  const traceId = 'a'.repeat(32)
  const problem = { type: 'https://flow.registrystack.org/problems/forbidden', title: 'Forbidden', status: 403,
    detail: 'Request refused.', code: 'flow.start.person-required', traceId }
  const client = new Client(new Transport({
    baseUrl: 'https://flow.example', token: () => 'fixture',
    fetch: async () => Response.json(problem, { status: 403, headers: {
      'content-type': 'application/problem+json', traceparent: '00-' + traceId + '-' + 'b'.repeat(16) + '-01',
    } }),
  }))
  await assert.rejects(client.call('startRun', { path: { flow: 'permit-renewal' }, body: {}, idempotencyKey: 'application-1' }),
    { kind: 'refused', status: 403, code: problem.code, traceId })
})

test('Flow reads its counters as text', async () => {
  const client = new Client(new Transport({
    baseUrl: 'https://flow.example', token: () => 'fixture',
    fetch: async () => new Response('flow_runs 1\n', { headers: { 'content-type': 'text/plain; version=0.0.4' } }),
  }))
  assert.equal((await client.call('getMetrics')).data.text, 'flow_runs 1\n')
})

const occurrence = 'sha256:' + 'a'.repeat(64)

function readHeldRequest(nextAction: string, round?: unknown) {
  const client = new Client(new Transport({
    baseUrl: 'https://flow.example', token: () => 'fixture',
    fetch: async () => Response.json({
      ...status, state: 'blocked', occurrences: {
        byState: { unknown: 1 }, byDisposition: {},
        details: { [occurrence]: { state: 'unknown', nextAction, round } },
      },
    }),
  }))
  return client.call('getRun', { path: { run } })
}

test('Flow status ties the round label to the held request', async () => {
  const { data } = await readHeldRequest('reconcile', 'round 2 of 3')
  assert.equal(data.occurrences?.details[occurrence]?.round, 'round 2 of 3')
  assert.equal(data.occurrences?.details[occurrence]?.nextAction, 'reconcile')
  await assert.rejects(readHeldRequest('reconcile', 2), { kind: 'unexpected', reason: 'schema' })
})

for (const action of ['cancel', 'close-unverified']) {
  test('Flow status preserves the ' + action + ' action for a held request', async () => {
    const { data } = await readHeldRequest(action)
    assert.equal(data.occurrences?.details[occurrence]?.nextAction, action)
  })
}

test('Flow status rejects an unknown action for a held request', async () => {
  await assert.rejects(readHeldRequest('unexpected-action'), { kind: 'unexpected', reason: 'schema' })
})

test('a page starts a flow, continues its own cases and reads one under its flow name', async () => {
  const flow = 'permit-renewal'
  const own = { run, flow, version: '1', state: status.state, admittedAt: status.admittedAt, statusLink: status.statusLink }
  const cursor = 'next+case/2='
  const calls: string[] = []
  const page = createRegistryClient({
    baseUrl: 'https://app.example/api/flow',
    fetch: async (target, init) => {
      const url = new URL(String(target))
      const headers = new Headers(init?.headers)
      assert.equal(init?.credentials, 'same-origin')
      assert.equal(headers.get('registry-client'), 'page')
      assert.equal(headers.has('authorization'), false)
      assert.equal(headers.has('txn-token'), false)
      calls.push(init?.method + ' ' + url.pathname)
      switch (url.pathname) {
        case '/api/flow/v1/flows/permit-renewal/runs':
          assert.equal(headers.get('idempotency-key'), 'application-1')
          assert.deepEqual(JSON.parse(String(init?.body)), { application: 'fixture' })
          return Response.json({ run, version: '1', receipt: run, statusLink: status.statusLink }, { status: 202 })
        case '/api/flow/v1/runs':
          if (!url.search) return Response.json({ items: [own], nextCursor: cursor })
          assert.equal(url.searchParams.get('cursor'), cursor)
          return Response.json({ items: [] })
        case '/api/flow/v1/runs/' + run:
          return Response.json({ ...own, output: { decision: 'approved' } })
        default: return assert.fail('Unexpected route ' + url)
      }
    },
  })
  const start = await page.flow.call('startRun',
    { path: { flow }, body: { application: 'fixture' }, idempotencyKey: 'application-1' })
  assert.equal(start.data.run, run)
  const { data: list } = await page.flow.call('listOwnRuns')
  assert.equal(list.items[0]?.flow, flow)
  const next = await page.flow.call('listOwnRuns', { query: { cursor: list.nextCursor } })
  assert.deepEqual(next.data.items, [])
  const { data } = await page.flow.call('getRun', { path: { run } })
  assert.equal(data.flow, flow)
  assert.deepEqual(data.output, { decision: 'approved' })
  assert.deepEqual(calls, ['POST /api/flow/v1/flows/permit-renewal/runs', 'GET /api/flow/v1/runs',
    'GET /api/flow/v1/runs', 'GET /api/flow/v1/runs/' + run])
})

test('the page leaves the proof to Session and accepts only its own case shape', async () => {
  let calls = 0
  const page = createRegistryClient({ baseUrl: 'https://app.example/api/flow', fetch: async () => {
    calls++
    return Response.json(status)
  } })
  // @ts-expect-error a page cannot operate a case as a service
  await assert.rejects(page.flow.call('getMetrics'), TypeError)
  // @ts-expect-error Session adds the proof
  await assert.rejects(page.flow.call('listOwnRuns', { headers: { 'Txn-Token': 'unexpected' } }), TypeError)
  assert.equal(calls, 0)
  await assert.rejects(page.flow.call('getRun', { path: { run } }), { kind: 'unexpected', reason: 'schema' })
  assert.equal(calls, 1)
})

test('a page preserves the role refusal from Flow', async () => {
  const code = 'flow.start.role-required'
  const problem = { type: 'https://flow.registrystack.org/problems/forbidden', title: 'Forbidden', status: 403,
    detail: 'Request refused.', code, traceId: 'a'.repeat(32) }
  const page = createRegistryClient({ baseUrl: 'https://app.example/api/flow', fetch: async () =>
    Response.json(problem, { status: 403, headers: { 'content-type': 'application/problem+json' } }) })
  await assert.rejects(page.flow.call('startRun', { path: { flow: 'permit-renewal' }, body: {}, idempotencyKey: 'permit-1' }),
    { kind: 'refused', status: 403, code })
})
