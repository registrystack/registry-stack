import test from 'node:test'
import assert from 'node:assert/strict'
import { Transport } from '../core.ts'
import { Client } from '../generated/casework.ts'

const id = '00000000-0000-4000-8000-000000000001'
const request = { request_id: id }
const ask = { ...request, ask_id: id }

function client(status: number, body: BodyInit | null = null) {
  return new Client(new Transport({
    baseUrl: 'https://casework.example.test',
    fetch: async () => new Response(body, { status }),
  }))
}

test('Casework returns declared empty answers', async () => {
  const missing = client(404)
  const replies = await Promise.all([
    missing.call('getReviewAsk', { path: ask }),
    missing.call('answerReviewAsk', {
      path: ask,
      idempotencyKey: 'fixture',
      body: {
        answeredAt: '2026-01-01T00:00:00Z',
        subject: { digest: 'sha256:' + '0'.repeat(64), id, source: 'fixture', type: 'fixture', version: '1' },
      },
    }),
    missing.call('getReviewDecisionDraft', { path: { task_id: id } }),
    missing.call('getReviewResult', { path: request }),
    client(410).call('getReviewResult', { path: request }),
    client(202).call('getReviewResult', { path: request }),
  ])
  assert.deepEqual(replies.map(({ status, data }) => [status, data]), [
    [404, undefined], [404, undefined], [404, undefined], [404, undefined], [410, undefined], [202, undefined],
  ])

  const draft = replies[2]
  if (draft.status === 404) {
    const data: undefined = draft.data
    assert.equal(data, undefined)
  }
})

test('Casework checks the status and body of empty answers', async () => {
  await assert.rejects(client(404, 'body').call('getReviewAsk', { path: ask }), {
    kind: 'unexpected', reason: 'schema', status: 404,
  })
  await assert.rejects(client(410).call('getReviewAsk', { path: ask }), {
    kind: 'unexpected', reason: 'status', status: 410,
  })
})

test('Casework retains the problem on a problem-bearing draft 404', async () => {
  const problem = {
    type: 'https://id.registrystack.org/problems/registry-casework/request/not-found',
    title: 'Route not found',
    status: 404,
    detail: 'The requested Casework route does not exist.',
    code: 'request.not-found',
    traceId: '0123456789abcdef0123456789abcdef',
  }
  const casework = new Client(new Transport({
    baseUrl: 'https://casework.example.test',
    fetch: async () => new Response(JSON.stringify(problem), {
      status: 404,
      headers: {
        'content-type': 'application/problem+json',
        traceparent: '00-' + problem.traceId + '-0123456789abcdef-01',
      },
    }),
  }))
  await assert.rejects(casework.call('getReviewDecisionDraft', { path: { task_id: id } }), {
    kind: 'refused', status: 404, problem,
  })
})
