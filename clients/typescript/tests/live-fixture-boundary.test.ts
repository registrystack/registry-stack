import assert from 'node:assert/strict'
import { test } from 'node:test'
import { startLocalIssuer } from './live/fixtures.ts'
import { fetchFixture, fixtureOrigin, readFixtureContract } from './live/fixture-http.ts'

test('fixture endpoints require the canonical numeric loopback origin and a port', () => {
  assert.equal(fixtureOrigin('http://127.0.0.1:49152'), 'http://127.0.0.1:49152')
  for (const origin of [
    undefined,
    'http://127.0.0.1',
    'http://127.0.0.1:0',
    'http://127.0.0.1:65536',
    'http://localhost:49152',
    'https://127.0.0.1:49152',
    'http://127.0.0.1:49152/',
    'http://127.0.0.1:49152?mode=test',
    'http://127.0.0.1:49152#test',
  ]) {
    assert.throws(() => fixtureOrigin(origin), /fixture origin/)
  }
})

test('fixture requests use fixed routes and reject redirects', async ({ mock }) => {
  const calls: Array<[unknown, RequestInit | undefined]> = []
  mock.method(globalThis, 'fetch', async (url: unknown, options?: RequestInit) => {
    calls.push([url, options])
    return new Response(null)
  })
  const origin = 'http://127.0.0.1:49152'
  const headers = { authorization: 'Bearer synthetic-test-value' }
  assert.throws(() => fetchFixture(origin + '/', 'adapterContract', { headers }), /fixture origin/)
  assert.throws(() => fetchFixture(origin + '/__stats', 'upstreamStats'), /fixture origin/)
  assert.equal(calls.length, 0)
  await fetchFixture(origin, 'adapterContract', { headers })
  await fetchFixture(origin, 'upstreamStats')
  assert.deepEqual(calls, [
    [origin + '/.well-known/registry-adapter/effective-contract', { headers, redirect: 'error' }],
    [origin + '/__stats', { redirect: 'error' }],
  ])
})

test('issuer logout returns a signed-out page and declines a requested return URL', async () => {
  const issuer = await startLocalIssuer()
  try {
    const logout = new URL('/logout', issuer.origin)
    const signedOut = await fetch(logout, { redirect: 'manual' })
    assert.equal(signedOut.status, 200)
    assert.equal(await signedOut.text(), 'Signed out')
    logout.searchParams.set('post_logout_redirect_uri', new URL('/return', issuer.origin).href)
    const declined = await fetch(logout, { redirect: 'manual' })
    assert.equal(declined.status, 400)
    assert.equal(declined.headers.get('location'), null)
    await declined.text()
  } finally {
    await issuer.close()
  }
})

const document = {
  apiVersion: 'id.registrystack.org/formats/adapter/effective-contract/v1alpha1',
  kind: 'AdapterEffectiveContract',
  digest: 'sha256:' + 'a'.repeat(64),
  contract: { operations: [{ id: 'read' }] },
  readiness: { ready: true, configuration: 'loaded', journal: 'available' },
}

test('fixture contract reader preserves the full document bytes and digest', async () => {
  const body = JSON.stringify(document, null, 2)
  const result = await readFixtureContract(new Response(body))
  assert.equal(new TextDecoder().decode(result.bytes), body)
  assert.equal(result.digest, document.digest)
})

test('fixture contract reader refuses invalid envelopes', async () => {
  for (const body of [
    '{}',
    JSON.stringify({ ...document, contract: [] }),
    JSON.stringify({ ...document, digest: 'sha256:1234' }),
    JSON.stringify({ ...document, extra: true }),
    JSON.stringify({ ...document, readiness: { ready: true } }),
  ]) {
    await assert.rejects(readFixtureContract(new Response(body)), /contract envelope/)
  }
})

test('fixture contract reader cancels when streamed bytes exceed the MCP file limit', async () => {
  let cancelled = false
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(1024 * 1024))
      controller.enqueue(new Uint8Array(1))
    },
    cancel() {
      cancelled = true
    },
  })
  await assert.rejects(readFixtureContract(new Response(stream)), /byte limit/)
  assert.equal(cancelled, true)
})
