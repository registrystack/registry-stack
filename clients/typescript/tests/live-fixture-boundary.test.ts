import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import http, { type IncomingMessage, type RequestOptions } from 'node:http'
import type { AddressInfo } from 'node:net'
import { PassThrough } from 'node:stream'
import { test } from 'node:test'
import { startLocalIssuer } from './live/fixtures.ts'
import { fetchFixtureStats, fixtureOrigin } from './live/fixture-http.ts'
import { fetchFixtureContract, readFixtureContract } from './live/fixture-contract.ts'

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

test('stats requests use the fixed route without credentials and reject redirects', async ({ mock }) => {
  const fetch = mock.method(globalThis, 'fetch', async () => new Response(null))
  const origin = 'http://127.0.0.1:49152'
  assert.throws(() => fetchFixtureStats(origin + '/__stats'), /fixture origin/)
  assert.equal(fetch.mock.callCount(), 0)
  await fetchFixtureStats(origin)
  assert.deepEqual(fetch.mock.calls[0]?.arguments, [origin + '/__stats', { redirect: 'error' }])
})

test('credentialed contract dispatch uses its own empty-proxy Node agent', async ({ mock }) => {
  mock.timers.enable({ apis: ['setTimeout'] })
  const stopped = new Error('stop before opening a connection')
  const get = mock.method(http, 'get', (_url: string, _options: RequestOptions) => { throw stopped })
  const fetch = mock.method(globalThis, 'fetch', () => { throw stopped })
  const origin = 'http://127.0.0.1:49152'
  const { signal } = new AbortController()
  await assert.rejects(fetchFixtureContract(origin + '/', 'synthetic', signal), /fixture origin/)
  assert.equal(get.mock.callCount(), 0)
  await assert.rejects(fetchFixtureContract(origin, 'synthetic', signal), stopped)
  assert.equal(fetch.mock.callCount(), 0)
  assert.equal(get.mock.callCount(), 1)
  const [url, options] = get.mock.calls[0]!.arguments
  assert.equal(String(url), origin + '/.well-known/registry-adapter/effective-contract')
  const agent = options.agent
  assert.ok(agent instanceof http.Agent)
  assert.notEqual(agent, http.globalAgent)
  assert.deepEqual(Reflect.get(agent, 'options').proxyEnv, {})
  mock.timers.tick(20_000)
  assert.equal(options.signal?.aborted, false)
  assert.deepEqual(options.headers, { authorization: 'Bearer synthetic', 'accept-encoding': 'identity' })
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

for (const phase of ['headers', 'body']) {
  test(`contract deadline tears down a request waiting for ${phase}`, async ({ mock }) => {
    mock.timers.enable({ apis: ['setTimeout'] })
    const response = Object.assign(new PassThrough(), { statusCode: 200, headers: {} })
    const request = Object.assign(new EventEmitter(), { destroy: mock.fn() })
    const destroyAgent = mock.method(http.Agent.prototype, 'destroy', () => {})
    let requestSignal: RequestOptions['signal']
    mock.method(http, 'get', (_url: string, options: RequestOptions, onResponse: (value: IncomingMessage) => void) => {
      requestSignal = options.signal
      requestSignal?.addEventListener('abort', () => {
        if (phase === 'headers') request.emit('error', requestSignal?.reason)
        else response.destroy(requestSignal?.reason)
      }, { once: true })
      if (phase === 'body') {
        onResponse(response as unknown as IncomingMessage)
        response.write('{')
      }
      return request
    })

    const result = fetchFixtureContract('http://127.0.0.1:49152', 'synthetic')
    await Promise.resolve()
    mock.timers.tick(19_999)
    assert.equal(requestSignal?.aborted, false)
    if (phase === 'body') response.write(' ')
    mock.timers.tick(1)
    assert.equal(requestSignal?.aborted, true)
    await assert.rejects(result, /effective contract timed out after 20000ms/)
    assert.equal(request.destroy.mock.callCount(), 1)
    assert.equal(destroyAgent.mock.callCount(), 1)
  })
}

test('fixture contract reader preserves the full document bytes and digest', async () => {
  const body = JSON.stringify(document, null, 2)
  const result = await readFixtureContract([new TextEncoder().encode(body)])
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
    await assert.rejects(readFixtureContract([new TextEncoder().encode(body)]), /contract envelope/)
  }
})

test('fixture contract reader stops when streamed bytes exceed the MCP file limit', async () => {
  let stopped = false
  async function* chunks() {
    try {
      yield new Uint8Array(1024 * 1024)
      yield new Uint8Array(1)
      assert.fail('read past the byte limit')
    } finally {
      stopped = true
    }
  }
  await assert.rejects(readFixtureContract(chunks()), /byte limit/)
  assert.equal(stopped, true)
})

test('direct contract GET preserves bytes, refuses redirects and encodings, and supports abort', async () => {
  const body = JSON.stringify(document, null, 2)
  let mode = 'identity'
  let calls = 0
  const abort = new AbortController()
  const server = http.createServer((request, response) => {
    calls++
    assert.equal(request.url, '/.well-known/registry-adapter/effective-contract')
    assert.equal(request.headers.authorization, 'Bearer synthetic')
    assert.equal(request.headers['accept-encoding'], 'identity')
    if (mode === 'redirect') {
      response.writeHead(302, { location: '/unexpected' }).end()
    } else if (mode === 'abort') {
      response.writeHead(200).write(body.slice(0, 10))
      abort.abort()
    } else {
      response.writeHead(200, { 'content-encoding': mode }).end(body)
    }
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const origin = 'http://127.0.0.1:' + (server.address() as AddressInfo).port
  try {
    const result = await fetchFixtureContract(origin, 'synthetic')
    assert.equal(new TextDecoder().decode(result.bytes), body)
    assert.equal(result.digest, document.digest)
    mode = 'redirect'
    await assert.rejects(fetchFixtureContract(origin, 'synthetic'), /HTTP 302/)
    mode = 'gzip'
    await assert.rejects(fetchFixtureContract(origin, 'synthetic'), /content encoding/)
    mode = 'abort'
    await assert.rejects(fetchFixtureContract(origin, 'synthetic', abort.signal), { name: 'AbortError' })
    await assert.rejects(fetchFixtureContract(origin, 'synthetic', abort.signal), { name: 'AbortError' })
    assert.equal(calls, 4)
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
  }
})
