import assert from 'node:assert/strict'
import test from 'node:test'
import { Transport } from '../core.ts'
import { Client } from '../generated/flow.ts'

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
  assert.deepEqual((await client.call('getRun', { path: { run } })).data.output, { decision: 'approved' })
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

function readHeldRequest(nextAction: string) {
  const client = new Client(new Transport({
    baseUrl: 'https://flow.example', token: () => 'fixture',
    fetch: async () => Response.json({
      ...status, state: 'blocked', occurrences: {
        byState: { unknown: 1 }, byDisposition: {},
        details: { [occurrence]: { state: 'unknown', nextAction } },
      },
    }),
  }))
  return client.call('getRun', { path: { run } })
}

for (const action of ['cancel', 'close-unverified']) {
  test('Flow status preserves the ' + action + ' action for a held request', async () => {
    const { data } = await readHeldRequest(action)
    assert.equal(data.occurrences?.details[occurrence]?.nextAction, action)
  })
}

test('Flow status rejects an unknown action for a held request', async () => {
  await assert.rejects(readHeldRequest('unexpected-action'), { kind: 'unexpected', reason: 'schema' })
})
