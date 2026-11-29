import assert from 'node:assert/strict'
import test from 'node:test'
import { RegistryError, Transport } from '../core.ts'
import { Client } from '../generated/render.ts'

test('Render renders and seals bytes, correlates calls, and refreshes bearer credentials', async () => {
  const versions = { projectVersion: '1', bundleHash: 'fixture', rendererVersion: '1', typstPin: 'fixture' }
  const body = { issuedAt: '2026-01-01T00:00:00Z', data: { name: 'Fixture' } }
  const pdf = new Uint8Array([37, 80, 68, 70])
  let acquired = 0
  const keys: string[] = []
  const client = new Client(new Transport({
    baseUrl: 'https://render.example',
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
        case '/v1/document-types': return Response.json({ ...versions, documentTypes: [{ id: 'notice', version: 1 }] })
        case '/v1/render/notice':
        case '/v1/seal/notice': {
          const key = headers.get('idempotency-key')
          assert.ok(key)
          keys.push(key)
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
  const rendered = await client.call('postV1RenderByType', { path: { type: 'notice' }, body })
  const sealed = await client.call('postV1SealByType', { path: { type: 'notice' }, body, idempotencyKey: 'caller-key' })
  assert.deepEqual(rendered.data, { bytes: pdf, mediaType: 'application/pdf' })
  assert.deepEqual(sealed.data, rendered.data)
  assert.equal(rendered.idempotencyKey, keys[0])
  assert.equal(keys[1], 'caller-key')
  assert.equal(acquired, 3)
})

test('Render decodes an invalid render request to RegistryError', async () => {
  const problem = { type: 'https://render.registrystack.org/problems/invalid-argument',
    title: 'invalid-argument', status: 400, detail: 'Check the request.',
    code: 'render.invalid-argument', traceId: 'a'.repeat(32) }
  const client = new Client(new Transport({
    baseUrl: 'https://render.example', token: () => 'fixture',
    fetch: async () => Response.json(problem, { status: 400, headers: {
      'content-type': 'application/problem+json', traceparent: '00-' + problem.traceId + '-' + 'b'.repeat(16) + '-01',
    } }),
  }))
  await assert.rejects(client.call('postV1RenderByType', {
    path: { type: 'notice' }, body: { issuedAt: '2026-01-01T00:00:00Z', data: {} },
  }), (error: unknown) => error instanceof RegistryError && error.status === 400 && error.code === problem.code)
})
