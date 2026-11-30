import test from 'node:test'
import assert from 'node:assert/strict'
import { Transport } from '../core.ts'
import { Client } from '../generated/casework.ts'

const id = '00000000-0000-4000-8000-000000000001'
const request = { request_id: id }
const ask = { ...request, ask_id: id }
const traceId = '0123456789abcdef0123456789abcdef'
const traceparent = '00-' + traceId + '-0123456789abcdef-01'

function client(status: number, body: BodyInit | null = null, headers: HeadersInit = { traceparent }) {
  return new Client(new Transport({
    baseUrl: 'https://casework.example.test',
    fetch: async () => new Response(body, { status, headers }),
  }))
}

const calls = [
  ['getReviewAsk', 404, (c: Client) => c.call('getReviewAsk', { path: ask })],
  ['answerReviewAsk', 404, (c: Client) => c.call('answerReviewAsk', {
    path: ask,
    idempotencyKey: 'fixture',
    body: {
      answeredAt: '2026-01-01T00:00:00Z',
      subject: { digest: 'sha256:' + '0'.repeat(64), id, source: 'fixture', type: 'fixture', version: '1' },
    },
  })],
  ['getReviewDecisionDraft', 404, (c: Client) => c.call('getReviewDecisionDraft', { path: { task_id: id } })],
  ['getReviewResult', 404, (c: Client) => c.call('getReviewResult', { path: request })],
  ['getReviewResult', 410, (c: Client) => c.call('getReviewResult', { path: request })],
] as const

for (const [operation, status, call] of calls) {
  test(operation + ' throws a typed refusal for a traced empty ' + status, async () => {
    await assert.rejects(call(client(status)), { kind: 'refused', status, problem: undefined, outcomeUnknown: false })
  })

  test(operation + ' checks the contract for a ' + status + ' problem', async () => {
    const problem = status === 404 ? {
      type: 'https://id.registrystack.org/problems/registry-casework/request/not-found',
      title: 'Route not found',
      detail: 'The requested Casework route does not exist.',
      code: 'request.not-found',
      status, traceId,
    } : {
      type: 'https://id.registrystack.org/problems/registry-casework/review/result-expired',
      title: 'Review result expired',
      detail: "The retained review result is no longer available. Reconcile through the producer's retained source correlation.",
      code: 'review.result-expired',
      status, traceId,
    }
    // The Rust operation catalogue declares a bare 404 for this mutation.
    const expected = operation === 'answerReviewAsk'
      ? { kind: 'unexpected', status, problem: undefined }
      : { kind: 'refused', status, problem }
    await assert.rejects(call(client(status, JSON.stringify(problem), {
      'content-type': 'application/problem+json', traceparent,
    })), expected)
  })

  test(operation + ' rejects an invalid empty ' + status, async () => {
    for (const response of [
      client(status, null, {}),
      client(status, null, { traceparent: '00-' + '0'.repeat(32) + '-0123456789abcdef-01' }),
      client(status, null, { traceparent: traceparent + ', ' + traceparent }),
      client(status, null, { traceparent, 'content-type': '' }),
      client(status, new Uint8Array([1])),
    ]) {
      await assert.rejects(call(response), { kind: 'unexpected', status, problem: undefined })
    }
  })
}

test('Casework returns an empty pending answer and rejects an undeclared bare status', async () => {
  const { status, data } = await client(202).call('getReviewResult', { path: request })
  assert.equal(status, 202)
  assert.equal(data, undefined)
  await assert.rejects(client(410).call('getReviewAsk', { path: ask }), { kind: 'unexpected', status: 410 })
})
