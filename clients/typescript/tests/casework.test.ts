import test from 'node:test'
import assert from 'node:assert/strict'
import { Transport } from '../core.ts'
import { Client, type Operations, type Schema_TaskGrantBounds, type Schema_TaskGrantView } from '../generated/casework.ts'

const id = '00000000-0000-4000-8000-000000000001'
const request = { requestId: id }

test('grant history keeps its original discriminator while new templates use Booking', async () => {
  const permissions = [{ service: 'clinic', location: 'north', actions: ['read'] }]
  const current = { type: 'booking', permissions } satisfies Schema_TaskGrantBounds
  const historical = { type: 'scheduling', permissions } satisfies Schema_TaskGrantView['bounds']
  // @ts-expect-error Historical grant bounds cannot be used for new templates.
  historical satisfies Schema_TaskGrantBounds
  const grant = {
    templateId: 'visits', templateVersion: '1', agent: { issuer: 'https://issuer.example', subject: 'agent' },
    client: 'office', resource: 'urn:example:visits', purpose: 'review', expiresAt: 1_800_000_000,
  }
  const grants = [
    { ...grant, id, scopes: ['booking:read'], bounds: current, invalidated: false },
    { ...grant, id: '00000000-0000-4000-8000-000000000002', scopes: ['scheduling:read'], bounds: historical, invalidated: true },
  ]
  const client = new Client(new Transport({
    baseUrl: 'https://casework.example.test', token: () => 'fixture',
    fetch: async () => Response.json({ grants }),
  }))
  const result = await client.call('listReviewTaskGrants', { path: { taskId: id } })
  assert.deepEqual(result.data.grants, grants)
})

test('acceptance recovery reads with the original submission key and digest', async () => {
  const digest = 'sha256:' + 'a'.repeat(64)
  const headers = { 'Registry-Review-Submission-Digest': digest }
  const requests: unknown[] = []
  let tokens = 0
  const client = new Client(new Transport({
    baseUrl: 'https://casework.example.test', token: () => { tokens++; return 'fixture' },
    fetch: async (url, init, operation) => {
      const sent = new Headers(init?.headers)
      requests.push([new URL(String(url)).pathname, init?.method, operation?.mutating,
        sent.get('idempotency-key'), sent.get('registry-review-submission-digest')])
      return new Response(null, { status: 503 })
    },
  }))
  await assert.rejects(client.call('lookupReviewAcceptance', { headers } as never),
    { name: 'TypeError', message: 'Receipt lookup requires its original idempotency key' })
  assert.equal(tokens, 0)
  await assert.rejects(client.call('lookupReviewAcceptance', { headers, idempotencyKey: 'original' }),
    { kind: 'unreachable', status: 503, outcomeUnknown: false })
  assert.deepEqual(requests, [['/v1/review-submissions/acceptance', 'GET', false, 'original', digest]])
})

test('redelivery targets one observed generation and never retries an uncertain write', async () => {
  const sent: Request[] = []
  const c = new Client(new Transport({
    baseUrl: 'https://casework.example.test',
    fetch: async (input, init) => {
      sent.push(new Request(input, init))
      return sent.length === 1
        ? new Response(null, { status: 503, headers: { 'Retry-After': '0' } })
        : new Response(null, { status: 204, headers: { traceparent } })
    },
  }))
  const submit = () => c.call('redeliverCompletion', {
    path: { eventId: id }, headers: { 'If-Match': '"3"' }, idempotencyKey: 'same-key',
    body: { reasonCode: 'receiver-recovered' },
  })
  await assert.rejects(submit())
  assert.equal(sent.length, 1)
  assert.equal((await submit()).status, 204)
  for (const req of sent) {
    assert.equal(req.method, 'POST')
    assert.equal(new URL(req.url).pathname, '/v1/operator/completion-deliveries/' + id + '/redeliver')
    assert.equal(req.headers.get('If-Match'), '"3"')
    assert.equal(req.headers.get('Idempotency-Key'), 'same-key')
    assert.deepEqual(await req.json(), { reasonCode: 'receiver-recovered' })
  }
})

test('operator reads send filters and the selected access profile to the operator routes', async () => {
  const paths: string[] = []
  const c = new Client(new Transport({
    baseUrl: 'https://casework.example.test',
    fetch: async (input, init) => {
      const url = new URL(input instanceof Request ? input.url : String(input))
      assert.equal(init?.method ?? 'GET', 'GET')
      paths.push(url.pathname)
      assert.equal(url.searchParams.get('accessProfile'), 'observer')
      if (url.pathname.endsWith('deliveries')) assert.equal(url.searchParams.get('requestId'), id)
      if (url.pathname.endsWith('requests')) assert.equal(url.searchParams.get('minAgeSeconds'), '120')
      const at = '2026-01-01T00:00:00Z'
      const data = url.pathname.endsWith('/review-requests/' + id)
        ? { requestId: id, createdAt: at, state: 'closed' }
        : url.pathname.endsWith('/completion-deliveries/' + id)
          ? { eventId: id, requestId: id, state: 'dead-lettered', attempts: 2, completedAt: at, updatedAt: at }
          : { items: [] }
      return Response.json(data, { headers: { traceparent } })
    },
  }))
  const query = { accessProfile: 'observer' }
  await c.call('listOperatorReviewRequests', { query: { ...query, state: 'closed', minAgeSeconds: 120 } })
  await c.call('getOperatorReviewRequest', { query, path: request })
  await c.call('listCompletionDeliveries', { query: { ...query, state: 'dead-lettered', requestId: id } })
  await c.call('getCompletionDelivery', { query, path: { eventId: id } })
  assert.deepEqual(paths, [
    '/v1/operator/review-requests', '/v1/operator/review-requests/' + id,
    '/v1/operator/completion-deliveries', '/v1/operator/completion-deliveries/' + id,
  ])
})
const ask = { ...request, askId: id }
const traceId = '0123456789abcdef0123456789abcdef'
const traceparent = '00-' + traceId + '-0123456789abcdef-01'

type SupervisionQuery = Operations['listSupervisoryReviewTasks']['input']['query']
const filter = { requestId: id, queue: 'licensing' }
void ([
  filter,
  { ...filter, state: 'open' },
  { ...filter, state: 'held' },
  { ...filter, state: 'decided' },
  // @ts-expect-error Supervision accepts only the three task states.
  { ...filter, state: 'pending' },
] satisfies SupervisionQuery[])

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
  ['getReviewDecisionDraft', 404, (c: Client) => c.call('getReviewDecisionDraft', { path: { taskId: id } })],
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

for (const problem of [
  {
    type: 'https://id.registrystack.org/problems/registry-casework/call-context/invalid',
    title: 'Invalid call context',
    detail: 'The call context is invalid. Obtain a fresh context for this bearer and audience.',
    code: 'call-context.invalid', status: 400, traceId,
  },
  {
    type: 'https://id.registrystack.org/problems/registry-casework/acting-for/unsupported',
    title: 'Acting for a party is unsupported',
    detail: 'Casework does not support acting for a party. Retry without a represented party.',
    code: 'acting-for.unsupported', status: 403, traceId,
  },
]) {
  test('Casework getReviewResult requires a matching type and trace for ' + problem.code, async () => {
    const { status, code } = problem
    const call = (body: typeof problem) => client(status, JSON.stringify(body), {
      'content-type': 'application/problem+json', traceparent,
    }).call('getReviewResult', { path: request })
    const unexpected = { kind: 'unexpected', status, problem: undefined, code: undefined }
    await assert.rejects(call(problem), { kind: 'refused', status, code, traceId, problem })
    const type = 'https://id.registrystack.org/problems/registry-casework/profile/not-authorized'
    await assert.rejects(call({ ...problem, type }), unexpected)
    await assert.rejects(call({ ...problem, traceId: '3'.repeat(32) }), unexpected)
  })
}

test('Casework returns an empty pending answer and rejects an undeclared bare status', async () => {
  const { status, data } = await client(202).call('getReviewResult', { path: request })
  assert.equal(status, 202)
  assert.equal(data, undefined)
  await assert.rejects(client(410).call('getReviewAsk', { path: ask }), { kind: 'unexpected', status: 410 })
})

test('Casework accepts source threads with absent optional fields and still requires message identity', async () => {
  const digest = 'sha256:' + '0'.repeat(64)
  const policy = { id: 'address-review', version: '1', digest }
  const taskContext = {
    taskId: id, requestId: id, requesterReference: 'case-1', policy,
    subject: { id, source: 'registry', type: 'proposal', version: '1', digest },
    context: { mode: 'current-source', reference: 'proposal-ref', bindingStatus: 'current' },
    policyClosure: {
      identity: policy, purpose: 'approval', stages: [], displaySchema: { type: 'object' },
      context: { mode: 'current-source', provider: 'registry', contract: { id: 'context', revision: digest, schemaDigest: digest } },
      retention: { terminalRetentionDays: 30, accountabilityRetentionDays: 30 },
      dependencies: {
        accessProfiles: [], queues: [], teams: [], clocks: [], calendars: [],
        contextProvider: null, taskTemplates: [], trustedProducers: [],
        inbox: { defaultPageSize: 25, maximumCandidateScan: 100, maximumSourceReads: 25,
          maximumConcurrentSourceReads: 4, pageDeadlineMilliseconds: 2000 },
      },
    },
  }
  const sentAt = '2026-12-01T10:00:00.000000Z'
  const official = { id, from: 'official', mine: true, sentAt, text: 'Received' }
  const erased = { id: '00000000-0000-4000-8000-000000000002', from: 'party', partyRole: 'owner', mine: false, sentAt }
  const link = { path: '/v1/proposals/' + id + '/messages', accessProfile: 'reviewer', operation: 'message' }
  const availability = { available: true, observedRevision: 2 }
  const links = {
    message: { ...link, method: 'POST', ifMatch: '"proposal-2"', availability },
    markRead: { ...link, method: 'POST', path: link.path + '/read', availability },
    list: { ...link, method: 'GET', availability },
  }
  const readContext = (messages: unknown) => client(200, JSON.stringify({ ...taskContext, messages }),
    { 'content-type': 'application/json', traceparent }).call('getReviewTaskContext', { path: { taskId: id } })

  const thread = { count: 2, unread: 1, lastSentAt: sentAt, items: [erased, official], links }
  assert.equal((await readContext(undefined)).data.messages, undefined)
  for (const messages of [{ count: 0, unread: 0, items: [], links }, { count: 2, unread: 1, lastSentAt: sentAt }, thread]) {
    const { data } = await readContext(messages)
    assert.deepEqual(data.messages, messages)
  }
  const { id: _id, ...withoutIdentity } = official
  await assert.rejects(readContext({ ...thread, items: [withoutIdentity] }), { kind: 'unexpected', reason: 'schema', status: 200 })
})

test('approval and advisory rejection surface a required reply as a typed refusal', async () => {
  const problem = {
    type: 'https://id.registrystack.org/problems/registry-casework/review/ask-answer-required',
    title: 'Review ask answer required',
    detail: 'Wait for the required reply before advancing the review. You can still end the review with a rejection or a request for changes if the policy allows it.',
    code: 'review.ask-answer-required', status: 409, traceId,
  }
  const casework = client(409, JSON.stringify(problem), {
    'content-type': 'application/problem+json', traceparent,
  })
  for (const decision of [
    { type: 'approve', outcome: 'approved' },
    { type: 'reject', outcome: 'refused', reason: 'Check the signature' },
  ] as const) {
    await assert.rejects(casework.call('decideReviewTask', {
      path: { taskId: id },
      headers: { 'If-Match': '"3"' },
      idempotencyKey: 'fixture-' + decision.type,
      body: { decision },
    }), { kind: 'refused', status: 409, code: problem.code, problem, outcomeUnknown: false })
  }
})

test('approveReviewTaskGrant accepts only the declared request.invalid details', async () => {
  for (const [detail, kind] of [
    ['The task grant assertion exceeds the 32768-byte exchange limit. Choose a template with fewer permissions, scopes or subject fields.', 'refused'],
    ['The Casework request is invalid.', 'refused'],
    ['Unrelated text.', 'unexpected'],
  ] as const) {
    const problem = {
      type: 'https://id.registrystack.org/problems/registry-casework/request/invalid',
      title: 'Invalid request', detail, code: 'request.invalid', status: 400, traceId,
    }
    const casework = client(400, JSON.stringify(problem), {
      'content-type': 'application/problem+json', traceparent,
      'Registry-Casework-Validation-Path': '$.assertion',
      'Registry-Casework-Validation-Reason': 'maximum-bytes-exceeded',
    })
    await assert.rejects(casework.call('approveReviewTaskGrant', {
      path: { taskId: id },
      headers: { 'If-Match': '"3"' },
      idempotencyKey: 'fixture',
      body: { templateId: 'review', templateVersion: '1' },
    }), kind === 'refused'
      ? { kind, status: 400, problem, detail, outcomeUnknown: false }
      : { kind, status: 400, problem: undefined })
  }
})
