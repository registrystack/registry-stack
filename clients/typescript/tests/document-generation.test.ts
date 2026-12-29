import assert from 'node:assert/strict'
import test from 'node:test'
import { RegistryError, Transport } from '../core.ts'
import { Client } from '../generated/document-generation.ts'

test('Document Generation renders and seals bytes without correlation-only Idempotency-Key, and refreshes bearer credentials', async () => {
  const versions = { projectVersion: '1', bundleHash: 'fixture', rendererVersion: '1', typstPin: 'fixture' }
  const body = { issuedAt: '2026-01-01T00:00:00Z', data: { name: 'Fixture' } }
  const pdf = new Uint8Array([37, 80, 68, 70])
  let acquired = 0
  const client = new Client(new Transport({
    baseUrl: 'https://document-generation.example',
    token: () => 'fixture-bearer-' + ++acquired,
    fetch: async (url, init) => {
      const path = new URL(String(url)).pathname
      const headers = new Headers(init?.headers)
      if (path.startsWith('/v1/')) {
        assert.equal(headers.get('authorization'), 'Bearer fixture-bearer-' + acquired)
      } else assert.equal(headers.has('authorization'), false)
      switch (path) {
        case '/health': return Response.json({ status: 'ok', ...versions })
        case '/ready': return Response.json({ status: 'ready', posture: 'development', developmentSettings: [] })
        case '/v1/document-types': return Response.json({ ...versions, documentTypes: [{
          id: 'notice', version: 1, entry: 'templates/notice.typ', labels: ['en'], pdfStandard: null, schema: null,
        }] })
        case '/v1/render/notice':
        case '/v1/seal/notice': {
          assert.equal(headers.has('idempotency-key'), false)
          assert.deepEqual(JSON.parse(String(init?.body)), body)
          return new Response(pdf, { headers: { 'content-type': 'application/pdf' } })
        }
        default: assert.fail('Unexpected route ' + path)
      }
    },
  }))
  assert.equal((await client.call('getHealth')).data.status, 'ok')
  assert.equal((await client.call('getReady')).data.status, 'ready')
  assert.equal((await client.call('getV1DocumentTypes')).data.documentTypes[0]?.id, 'notice')
  const rendered = await client.call('postV1RenderByType', { path: { documentType: 'notice' }, body })
  const sealed = await client.call('postV1SealByType', { path: { documentType: 'notice' }, body })
  assert.deepEqual(rendered.data, { bytes: pdf, mediaType: 'application/pdf' })
  assert.deepEqual(sealed.data, rendered.data)
  assert.equal(rendered.idempotencyKey, undefined)
  assert.equal(sealed.idempotencyKey, undefined)
  assert.equal(acquired, 3)
})

for (const [status, title, code] of [
  [400, 'invalid-argument', 'call-context.invalid'],
  [403, 'forbidden', 'acting-for.unsupported'],
] as const) {
  test('Document Generation inventory preserves the ' + code + ' refusal and trace', async () => {
    const traceId = 'a'.repeat(32)
    const problem = { type: 'https://document-generation.registrystack.org/problems/' + title,
      title, status, detail: 'Request refused.', code, traceId }
    const client = new Client(new Transport({
      baseUrl: 'https://document-generation.example', token: () => 'fixture',
      fetch: async () => Response.json(problem, { status, headers: {
        'content-type': 'application/problem+json', traceparent: '00-' + traceId + '-' + 'b'.repeat(16) + '-01',
      } }),
    }))
    await assert.rejects(client.call('getV1DocumentTypes'), { kind: 'refused', status, code, traceId })
  })
}

test('Document Generation decodes an invalid render request to RegistryError', async () => {
  const problem = { type: 'https://document-generation.registrystack.org/problems/invalid-argument',
    title: 'invalid-argument', status: 400, detail: 'Check the request.',
    code: 'document-generation.invalid-argument', traceId: 'a'.repeat(32) }
  const client = new Client(new Transport({
    baseUrl: 'https://document-generation.example', token: () => 'fixture',
    fetch: async () => Response.json(problem, { status: 400, headers: {
      'content-type': 'application/problem+json', traceparent: '00-' + problem.traceId + '-' + 'b'.repeat(16) + '-01',
    } }),
  }))
  await assert.rejects(client.call('postV1RenderByType', {
    path: { documentType: 'notice' }, body: { issuedAt: '2026-01-01T00:00:00Z', data: {} },
  }), (error: unknown) => error instanceof RegistryError && error.status === 400 && error.code === problem.code)
})

test('Document Generation bounds negotiated JSON responses and decodes both envelopes', async () => {
  const digest = 'sha256:' + 'a'.repeat(64)
  const common = { pdfBase64: 'JVBERg==', dataDigest: digest, packageDigest: digest, documentVersion: 'notice v1', warnings: [] }
  const envelope = { ...common, pdfDigest: digest, requestDigest: digest }
  const sealed = { ...common, documentDigest: digest, signedFileDigest: digest,
    seal: { id: 'fixture', level: 'B-B', certificateDigest: digest } }
  let extra = ''
  let omitted = ''
  const client = new Client(new Transport({
    baseUrl: 'https://document-generation.example',
    maxResponseBytes: 1024,
    fetch: async (url, init) => {
      assert.equal(new Headers(init?.headers).get('accept'), 'application/json')
      const response = String(url).includes('/seal/') ? sealed : envelope
      return Response.json({ ...response, extra, [omitted]: undefined })
    },
  }))
  const values = { path: { documentType: 'notice' }, body: { issuedAt: '2026-01-01T00:00:00Z', data: {} },
    accept: 'application/json' as const }
  for (const operation of ['postV1RenderByType', 'postV1SealByType'] as const) {
    extra = ''
    const { data } = await client.call(operation, values)
    assert.ok('pdfBase64' in data)
    assert.equal(data.pdfBase64, envelope.pdfBase64)
    assert.equal(data.packageDigest, digest)
    if (operation === 'postV1RenderByType') assert.ok('requestDigest' in data && data.requestDigest === digest)
    extra = 'x'.repeat(1024)
    await assert.rejects(client.call(operation, values),
      (error: unknown) => error instanceof RegistryError && error.reason === 'too-large')
  }
  extra = ''
  for (omitted of ['packageDigest', 'requestDigest']) {
    await assert.rejects(client.call('postV1RenderByType', values), { kind: 'unexpected', reason: 'schema' })
  }
})

test('Document Generation exposes anonymous OpenAPI and preserves inventory and seal refusals', async () => {
  let status = 200
  const problem = { type: 'about:blank', title: 'Refused', detail: 'Fixture refusal',
    code: 'document-generation.not-found', traceId: 'a'.repeat(32) }
  const client = new Client(new Transport({
    baseUrl: 'https://document-generation.example',
    token: () => 'fixture-bearer',
    fetch: async (url, init) => {
      if (String(url).endsWith('/openapi.json')) {
        assert.equal(new Headers(init?.headers).has('authorization'), false)
        return Response.json({ openapi: '3.1.0', info: { title: 'Registry Document Generation', version: '1.0.0' }, paths: {} })
      }
      return Response.json({ ...problem, status }, { status, headers: { 'content-type': 'application/problem+json' } })
    },
  }))
  assert.equal((await client.call('getOpenapiJson')).data.openapi, '3.1.0')
  for (status of [401, 403, 503]) {
    await assert.rejects(client.call('getV1DocumentTypes'), (error: unknown) =>
      error instanceof RegistryError && error.code === problem.code && error.traceId === problem.traceId
      && error.kind === (status === 503 ? 'unreachable' : 'refused'))
  }
  status = 404
  await assert.rejects(client.call('postV1SealByType', {
    path: { documentType: 'notice' }, body: { issuedAt: '2026-01-01T00:00:00Z', data: {} },
  }), (error: unknown) => error instanceof RegistryError && error.kind === 'refused' && error.code === problem.code)
})

test('A moving Document Generation JSON response keeps the whole-call deadline', async () => {
  const client = new Client(new Transport({
    baseUrl: 'https://document-generation.example',
    timeoutMs: 150,
    fetch: async () => new Response(new ReadableStream<Uint8Array>({
      async pull(controller) {
        await new Promise(resolve => setTimeout(resolve, 20))
        controller.enqueue(new Uint8Array([32]))
      },
    }), { headers: { 'content-type': 'application/json' } }),
  }))
  const caller = new AbortController()
  const stop = setTimeout(() => caller.abort(), 500)
  try {
    await assert.rejects(client.call('postV1RenderByType', {
      path: { documentType: 'notice' }, body: { issuedAt: '2026-01-01T00:00:00Z', data: {} },
      accept: 'application/json', signal: caller.signal,
    }), (error: unknown) => error instanceof RegistryError && error.reason === 'timeout' && error.status === 200)
  } finally {
    clearTimeout(stop)
  }
})
