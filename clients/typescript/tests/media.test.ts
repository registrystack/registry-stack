import test from 'node:test'
import { make } from './helpers.ts'
import assert from 'node:assert/strict'
import { Client as Evidence } from '../generated/evidence.ts'
import { Client as Documents } from '../generated/documents.ts'
import { Client as Notifications } from '../generated/notifications.ts'
import { Client as Booking } from '../generated/booking.ts'
import { Client as Facility } from '../generated/breg-facility.ts'
import { Transport } from '../core.ts'
import { validator } from '../schema.ts'
import { generate } from '../generate.ts'
import { readFileSync } from 'node:fs'

const fixture = (fetch: typeof globalThis.fetch) => ({
  baseUrl: 'https://registry.example', token: () => undefined, fetch,
})
const bytes = Uint8Array.of(0, 255, 7)
const traceId = '1'.repeat(32)
const traceparent = '00-' + traceId + '-' + '2'.repeat(16) + '-01'

test('Documents download accepts its declared wildcard and returns exact bytes and media', async () => {
  const documents = make(Documents, fixture(async () =>
    new Response(bytes, { headers: { 'Content-Type': 'application/pdf' } })))
  const result = await documents.call('downloadDocumentVersion', {
    path: { documentId: 'fixture', versionId: 'fixture' },
  })
  assert.deepEqual(result.data, { bytes, mediaType: 'application/pdf' })
})

test('BReg attachment accepts its declared wildcard and returns exact bytes and media', async () => {
  let media = 'application/octet-stream'
  const facility = make(Facility, fixture(async () =>
    new Response(bytes, { headers: { 'Content-Type': media } })))
  const first = await facility.call('proposals.attachments.supporting-document.get', {
    path: { proposal_id: 'fixture' },
    query: { accessProfile: 'facility-correction-author', submissionVersion: 1 },
  })
  assert.deepEqual(first.data, { bytes, mediaType: 'application/octet-stream' })
  media = 'application/pdf'
  const second = await facility.call('proposals.attachments.supporting-document.get', {
    path: { proposal_id: 'fixture' },
    query: { accessProfile: 'facility-correction-author', submissionVersion: 1 },
  })
  assert.deepEqual(second.data, { bytes, mediaType: 'application/pdf' })
})

test('Evidence supports declared compact credentials and typed Accept negotiation', async () => {
  const credential = 'header.payload.signature~'
  let media = 'application/dc+sd-jwt'
  const evidence = make(Evidence, fixture(async (_url, init) => {
    assert.equal(new Headers(init?.headers).get('accept'), 'application/dc+sd-jwt')
    return new Response(credential, { headers: { 'Content-Type': media } })
  }))
  const options = { body: { purpose: 'fixture', requestNonce: 'fixture', requirement: 'fixture', subjects: [] }, accept: 'application/dc+sd-jwt' as const }
  assert.deepEqual((await evidence.call('createEvidence', options)).data, { text: credential, mediaType: media })
  media = 'application/jwt'
  await assert.rejects(evidence.call('createEvidence', options), { kind: 'unexpected' })
})

test('bodyless response retains status and rejects a transmitted body', async () => {
  const booking = make(Booking, fixture(async (_url, init) => {
    assert.equal(new Headers(init?.headers).has('idempotency-key'), false)
    return new Response(null, { status: 204 })
  }))
  const result = await booking.call('releaseHold', { path: { holdId: 'fixture' } })
  assert.equal(result.data, undefined)
  assert.equal(result.status, 204)
  assert.equal(result.idempotencyKey, undefined)
  const transport = new Transport(fixture(async () => new Response('body')))
  await assert.rejects(transport.call({ method: 'GET', path: '/health', responses: { 200: [{ mode: 'empty' }] } }),
    { kind: 'unexpected', status: 200 })
})

test('response byte cap cancels a streaming answer', async () => {
  let cancelled = false
  const transport = new Transport({ ...fixture(async () => new Response(new ReadableStream({
    start(controller) { controller.enqueue(bytes) },
    cancel() { cancelled = true },
  }))), maxResponseBytes: 2 })
  await assert.rejects(transport.call({ method: 'GET', path: '/health', responses: { 200: [{ mode: 'empty' }] } }),
    { kind: 'unexpected', status: 200 })
  assert.equal(cancelled, true)
})

test('Evidence conditional GET accepts its declared 304 and retains ETag', async () => {
  const evidence = make(Evidence, fixture(async (_url, init) => {
    assert.equal(new Headers(init?.headers).get('if-none-match'), '"current"')
    return new Response(null, { status: 304, headers: { ETag: '"current"' } })
  }))
  const result = await evidence.call('getEvidenceJwks', { headers: { 'If-None-Match': '"current"' } })
  assert.equal(result.status, 304)
  const noBody: undefined = result.data
  assert.equal(noBody, undefined)
  assert.equal(result.headers.get('etag'), '"current"')
})

test('Documents label pattern allows ordinary text and rejects control characters', () => {
  const contract = JSON.parse(readFileSync(new URL(
    '../../../products/documents/generated/registry-documents.openapi.json', import.meta.url,
  ), 'utf8'))
  const label = validator({}, contract.components.schemas.DocumentLabel)
  assert.equal(label('Birth certificate'), true)
  assert.equal(label('Birth\u0007certificate'), false)
})

test('response objects tolerate later fields while known members remain validated', async () => {
  const rule = validator({}, { type: 'object', additionalProperties: false,
    required: ['items'], properties: { items: { type: 'array' } } })
  assert.equal(rule({ items: [], futureField: true }), true)
  assert.equal(rule({ futureField: true }), false)
  assert.equal(rule({ items: 'wrong', futureField: true }), false)
})

test('closed enums stay strict while x-extensible-enum generates open string unions and validators', () => {
  const closed = { type: 'string', enum: ['pending', 'approved'] }
  assert.equal(validator({}, closed)('pending'), true)
  assert.equal(validator({}, closed)('quarantined'), false)

  const spec = {
    openapi: '3.1.0',
    info: { title: 'Test API', version: '1.0.0' },
    paths: {
      '/v1/items': {
        get: {
          operationId: 'listItems',
          responses: {
            '200': {
              description: 'ok',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ItemStatus' },
                },
              },
            },
          },
        },
      },
    },
    components: {
      schemas: {
        ItemStatus: { type: 'string', 'x-extensible-enum': ['pending', 'approved'] },
      },
    },
  }
  const output = generate(JSON.stringify(spec), { product: 'documents', coreImport: '../core.ts', schemaImport: '../schema.ts' })
  assert.match(output, /\("pending" \| "approved" \| \(string & \{\}\)\)/)
  assert.doesNotMatch(output, /x-extensible-enum/)
  const openRule = validator({}, { type: 'string' })
  assert.equal(openRule('quarantined'), true)
  assert.equal(openRule(42), false)

  for (const invalid of [[], [1], 'pending']) {
    const bad = structuredClone(spec)
    ;(bad.components.schemas.ItemStatus as Record<string, unknown>)['x-extensible-enum'] = invalid
    assert.throws(() => generate(JSON.stringify(bad), { product: 'documents', coreImport: '../core.ts', schemaImport: '../schema.ts' }), /x-extensible-enum/)
  }
})

test('wildcard uploads require a concrete media type and a binary or string body', async () => {
  let requests = 0
  const documents = make(Documents, fixture(async (_url, init) => {
    requests++
    assert.equal(new Headers(init?.headers).get('content-type'), 'application/octet-stream')
    assert.equal(init?.body, 'fixture')
    return new Response(null, { status: 503 })
  }))
  const options = { path: { uploadId: 'fixture' }, body: 'fixture', contentType: 'application/octet-stream' }
  await assert.rejects(documents.call('uploadDocumentContent', { ...options, contentType: '*/*' }),
    { name: 'TypeError', message: 'Invalid request media type' })
  await assert.rejects(documents.call('uploadDocumentContent', { ...options, body: {} as never }),
    { name: 'TypeError', message: 'Binary request body must be a Uint8Array, Blob or string' })
  assert.equal(requests, 0)
  await assert.rejects(documents.call('uploadDocumentContent', options), {
    kind: 'unreachable', outcomeUnknown: true, idempotencyKey: undefined,
  })
  assert.equal(requests, 1)
})

test('unknown generated names reject asynchronously', async () => {
  const facility = make(Facility, fixture(async () => { throw new Error('unexpected fetch') }))
  await assert.rejects(facility.call('unknown' as never, {} as never), TypeError)
  await assert.rejects(facility.invoke('unknown' as never, {} as never), TypeError)
})

for (const problem of [
  {
    type: 'https://id.registrystack.org/problems/registry-notifications/call-context/invalid',
    title: 'Call context invalid',
    detail: 'The signed call context could not be verified for this request.',
    code: 'call-context.invalid', status: 400, traceId,
  },
  {
    type: 'https://id.registrystack.org/problems/registry-notifications/acting-for/unsupported',
    title: 'Acting for a party is unsupported',
    detail: 'Notifications does not accept requests on behalf of a represented party.',
    code: 'acting-for.unsupported', status: 403, traceId,
  },
]) {
  test('Notifications getMessage requires a matching type and trace for ' + problem.code, async () => {
    const { status, code } = problem
    const headers = { 'content-type': 'application/problem+json', traceparent }
    const call = (body: typeof problem) =>
      make(Notifications, fixture(async () => Response.json(body, { status, headers })))
        .call('getMessage', { path: { messageId: 'fixture' } })
    const unexpected = { kind: 'unexpected', status, problem: undefined, code: undefined }
    await assert.rejects(call(problem), { kind: 'refused', status, code, traceId, problem })
    const type = 'https://id.registrystack.org/problems/registry-notifications/profile/not-authorized'
    await assert.rejects(call({ ...problem, type }), unexpected)
    await assert.rejects(call({ ...problem, traceId: '3'.repeat(32) }), unexpected)
  })
}

test('Notifications only exposes retry delay on a declared, correlated refusal', async () => {
  let type = 'https://id.registrystack.org/problems/registry-notifications/rate-limit/exceeded'
  const notifications = make(Notifications, fixture(async () => new Response(JSON.stringify({
    type, status: 429, title: 'Too Many Requests', code: 'rate-limit.exceeded', detail: 'Try again later', traceId,
  }), { status: 429, headers: { 'Content-Type': 'application/problem+json', 'Retry-After': '30', traceparent } })))
  const call = () => notifications.call('submitMessage', { body: { senderProfile: 'fixture', to: { email: 'fixture@example.org' }, content: { text: 'fixture' } } })
  await assert.rejects(call(), { kind: 'refused', code: 'rate-limit.exceeded', retryAfterSeconds: 30 })
  type = 'https://id.registrystack.org/problems/registry-notifications/quota/exceeded'
  await assert.rejects(call(), { kind: 'unexpected', retryAfterSeconds: undefined, code: undefined })
})

test('receipt lookup refuses a missing original key before dispatch', async () => {
  let requests = 0
  const notifications = make(Notifications, fixture(async () => {
    requests++
    return new Response(null, { status: 500 })
  }))
  await assert.rejects(notifications.call('readMessageReceipt', { body: {} } as never),
    { name: 'TypeError', message: 'Receipt lookup requires its original idempotency key' })
  assert.equal(requests, 0)
})

test('Document Store receipt reads repeat the original key and body without creating anything', async () => {
  const requests: unknown[] = []
  let tokens = 0
  const documents = make(Documents, {
    baseUrl: 'https://registry.example', token: () => { tokens++; return 'fixture' },
    writeIdempotencyKey: () => assert.fail('receipt read requested a write key'),
    fetch: async (url, init, operation) => {
      requests.push([new URL(String(url)).pathname, operation?.mutating,
        new Headers(init?.headers).get('idempotency-key'), JSON.parse(String(init?.body))])
      return Response.json({ status: 'absent' })
    },
  })
  const reservation = { policyId: 'notice', expectedDigest: 'sha256:' + 'a'.repeat(64), length: 5, mediaType: 'application/pdf' }
  const grant = { versionId: 'v1', grantee: { kind: 'human', subject: 'reader' } } as const
  const path = { documentId: 'notice' }
  const missing = { name: 'TypeError', message: 'Receipt lookup requires its original idempotency key' }
  await assert.rejects(documents.call('readDocumentReservationReceipt', { body: reservation } as never), missing)
  await assert.rejects(documents.call('readDocumentGrantReceipt', { path, body: grant } as never), missing)
  assert.equal(tokens, 0)
  await documents.call('readDocumentReservationReceipt', { body: reservation, idempotencyKey: 'reserve' })
  await documents.call('readDocumentGrantReceipt', { path, body: grant, idempotencyKey: 'grant' })
  assert.deepEqual(requests, [
    ['/v1/document-reservation-receipts', false, 'reserve', reservation],
    ['/v1/documents/notice/grant-receipts', false, 'grant', grant],
  ])
})

test('Document Store settlements close the original key and never a generated one', async () => {
  const requests: unknown[] = []
  const documents = make(Documents, {
    baseUrl: 'https://registry.example', token: () => 'fixture',
    fetch: async (url, init, operation) => {
      requests.push([new URL(String(url)).pathname, operation?.mutating,
        new Headers(init?.headers).get('idempotency-key'), JSON.parse(String(init?.body))])
      return Response.json({ status: 'closed' })
    },
  })
  const reservation = { policyId: 'notice', expectedDigest: 'sha256:' + 'a'.repeat(64), length: 5, mediaType: 'application/pdf' }
  const grant = { versionId: 'v1', grantee: { kind: 'human', subject: 'reader', issuer: 'https://people.example' } } as const
  const path = { documentId: 'notice' }
  const missing = { name: 'TypeError', message: 'Receipt lookup requires its original idempotency key' }
  await assert.rejects(documents.call('settleDocumentReservation', { body: reservation } as never), missing)
  await assert.rejects(documents.call('settleDocumentGrant', { path, body: grant } as never), missing)
  await documents.call('settleDocumentReservation', { body: reservation, idempotencyKey: 'reserve' })
  await documents.call('settleDocumentGrant', { path, body: grant, idempotencyKey: 'grant' })
  assert.deepEqual(requests, [
    ['/v1/document-reservation-settlements', true, 'reserve', reservation],
    ['/v1/documents/notice/grant-settlements', true, 'grant', grant],
  ])
})

test('a grant names the issuer of its recipient, and an unknown issuer is refused by its code', async () => {
  const body = { versionId: 'v1', grantee: { kind: 'human', subject: 'reader', issuer: 'https://people.example' } } as const
  let sent: unknown
  const documents = make(Documents, fixture(async (_url, init) => {
    sent = JSON.parse(String(init?.body))
    return Response.json({
      type: 'https://id.registrystack.org/problems/registry-documents/document-grant/issuer-unknown',
      title: 'Recipient issuer unknown', status: 422, code: 'document-grant.issuer-unknown', traceId,
      detail: 'The grant names a recipient at an issuer this deployment accepts no sign-in from.',
    }, { status: 422, headers: { 'content-type': 'application/problem+json', traceparent } })
  }))
  await assert.rejects(documents.call('issueDocumentGrant', { path: { documentId: 'notice' }, body, idempotencyKey: 'grant' }),
    { kind: 'refused', status: 422, code: 'document-grant.issuer-unknown' })
  assert.deepEqual(sent, body)
})

test('Notifications settlement closes the original key and never a generated one', async () => {
  const requests: unknown[] = []
  const notifications = make(Notifications, {
    baseUrl: 'https://registry.example', token: () => 'fixture',
    fetch: async (url, init, operation) => {
      requests.push([new URL(String(url)).pathname, operation?.mutating,
        new Headers(init?.headers).get('idempotency-key')])
      return Response.json({ outcome: 'prevented', binding: 'sha256:' + 'a'.repeat(64) })
    },
  })
  const body = {} as never
  await assert.rejects(notifications.call('settleMessage', { body } as never),
    { name: 'TypeError', message: 'Receipt lookup requires its original idempotency key' })
  assert.deepEqual(requests, [])
  await notifications.call('settleMessage', { body, idempotencyKey: 'original-key' })
  assert.deepEqual(requests, [['/v1/messages/settle', true, 'original-key']])
})

test('Booking receipt lookup needs the original key and sends exactly it as a read', async () => {
  const keys: Array<string | null> = []
  const booking = make(Booking, fixture(async (_url, init) => {
    keys.push(new Headers(init?.headers).get('idempotency-key'))
    return new Response(null, { status: 503 })
  }))
  const body = {} as never
  await assert.rejects(booking.call('readAppointmentReceipt', { body } as never),
    { name: 'TypeError', message: 'Receipt lookup requires its original idempotency key' })
  assert.deepEqual(keys, [])
  await assert.rejects(booking.call('readAppointmentReceipt', { body, idempotencyKey: 'original-key' }),
    { kind: 'unreachable', status: 503, outcomeUnknown: false, idempotencyKey: 'original-key' })
  assert.deepEqual(keys, ['original-key'])
})

test('a signed review completion sends the signed bytes unchanged and no bearer credential', async () => {
  const signed = new TextEncoder().encode('{ "id" : "evt-1",\n  "type": "fixture" }\n')
  let asked = 0
  let seen: { path: string; body: unknown; authorization: string | null; credentials: unknown } | undefined
  const registry = make(Facility, { baseUrl: 'https://registry.example', token: () => { asked++; return 'bearer' },
    fetch: async (url, init) => {
      seen = { path: new URL(String(url)).pathname, body: init?.body,
        authorization: new Headers(init?.headers).get('authorization'), credentials: init?.credentials }
      return new Response(null, { status: 204 })
    } })
  const headers = { 'Registry-Recipient-Binding': 'fixture', 'webhook-id': '00000000-0000-4000-8000-000000000001', 'webhook-timestamp': '1614265330', 'webhook-signature': 'v1,fixture' }
  const answer = await registry.call('receiveReviewCompletion', { headers, body: signed })
  assert.equal(answer.status, 204)
  assert.ok(seen?.body instanceof Uint8Array)
  assert.equal(seen.path, '/v1/review-completions')
  assert.deepEqual(seen.body, signed)
  assert.equal(seen.authorization, null)
  assert.equal(seen.credentials, 'omit')
  assert.equal(asked, 0)
  await assert.rejects(registry.call('receiveReviewCompletion', { headers,
    body: { id: 'evt-1' } as never }), { name: 'TypeError', message: 'Signed request body must be the signed bytes' })
})

test('Booking getAppointment recognizes acting-for.unsupported as a typed refusal', async () => {
  const problem = {
    type: 'https://id.registrystack.org/problems/registry-booking/acting-for/unsupported',
    title: 'Acting for a party is unsupported',
    detail: 'This operation does not support acting for a party.',
    code: 'acting-for.unsupported', status: 403, traceId,
  }
  const headers = { 'content-type': 'application/problem+json', traceparent }
  const call = (body: Record<string, unknown>) =>
    make(Booking, fixture(async () => Response.json(body, { status: 403, headers })))
      .call('getAppointment', { path: { appointmentId: 'fixture' } })
  const unexpected = { kind: 'unexpected', status: 403, problem: undefined, code: undefined }
  await assert.rejects(call(problem), { kind: 'refused', status: 403, code: problem.code, traceId, problem })
  const type = 'https://id.registrystack.org/problems/registry-booking/profile/not-authorized'
  await assert.rejects(call({ ...problem, type }), unexpected)
  const { traceId: _traceId, ...withoutTrace } = problem
  await assert.rejects(call(withoutTrace), unexpected)
})
