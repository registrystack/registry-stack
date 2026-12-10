import { strict as assert } from 'node:assert'
import { randomBytes } from 'node:crypto'
import { createServer, request as httpRequest } from 'node:http'
import { connect as netConnect } from 'node:net'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'
import { test } from 'node:test'
import { validIssuerSetCookie, isLoopbackHost, hasBrowserSignals, startPreviewGateway } from '../gateway.mjs'

// --- Unit tests for validIssuerSetCookie ---

test('validIssuerSetCookie accepts a cookie with all required attributes', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/_rstack/issuer; Secure; HttpOnly'
  assert.equal(validIssuerSetCookie(value, prefix, true), true)
})

test('validIssuerSetCookie accepts case-insensitive attribute names', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; path=/_rstack/issuer; SECURE; httpOnly'
  assert.equal(validIssuerSetCookie(value, prefix, true), true)
})

test('validIssuerSetCookie rejects when Path is missing', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Secure; HttpOnly'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie rejects when Path has wrong value', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/; Secure; HttpOnly'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie rejects when Secure is missing', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/_rstack/issuer; HttpOnly'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie rejects when HttpOnly is missing', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/_rstack/issuer; Secure'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie rejects when Domain is present', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/_rstack/issuer; Secure; HttpOnly; Domain=example.test'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie rejects a bare Domain attribute', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/_rstack/issuer; Secure; HttpOnly; Domain'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie rejects when cookie name does not match prefix', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = 'other_cookie=opaque; Path=/_rstack/issuer; Secure; HttpOnly'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie skips attribute validation on loopback (isPublic=false)', () => {
  const prefix = 'rstack_dev_session_abc123='
  // No Path, no Secure, no HttpOnly: still accepted on loopback.
  const value = prefix + 'opaque'
  assert.equal(validIssuerSetCookie(value, prefix, false), true)
})

test('validIssuerSetCookie skips validation on loopback but still checks the name prefix', () => {
  const prefix = 'rstack_dev_session_abc123='
  const value = 'other_cookie=opaque'
  assert.equal(validIssuerSetCookie(value, prefix, false), false)
})

test('validIssuerSetCookie rejects Domain with whitespace around equals', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/_rstack/issuer; Secure; HttpOnly; Domain = example.test'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie rejects duplicate Path attributes', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/_rstack/issuer; Path=/; Secure; HttpOnly'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie rejects case-different Path value', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/_RSTACK/ISSUER; Secure; HttpOnly'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

test('validIssuerSetCookie rejects Path=/ even after correct Path', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  const value = prefix + 'opaque; Path=/_rstack/issuer; Secure; HttpOnly; Path=/'
  assert.equal(validIssuerSetCookie(value, prefix, true), false)
})

// --- Unit tests for isLoopbackHost ---

test('isLoopbackHost detects 127.0.0.1 addresses', () => {
  assert.equal(isLoopbackHost('127.0.0.1:8080'), true)
  assert.equal(isLoopbackHost('127.0.0.1'), true)
})

test('isLoopbackHost detects IPv6 loopback', () => {
  assert.equal(isLoopbackHost('[::1]:8080'), true)
  assert.equal(isLoopbackHost('[::1]'), true)
})

test('isLoopbackHost detects localhost', () => {
  assert.equal(isLoopbackHost('localhost:8080'), true)
  assert.equal(isLoopbackHost('localhost'), true)
  assert.equal(isLoopbackHost('LOCALHOST:8080'), true)
})

test('isLoopbackHost rejects public hosts', () => {
  assert.equal(isLoopbackHost('preview.example.test'), false)
  assert.equal(isLoopbackHost('preview.example.test:8443'), false)
})

test('isLoopbackHost rejects domains that start with a loopback name', () => {
  assert.equal(isLoopbackHost('localhost.example.test'), false)
  assert.equal(isLoopbackHost('127.0.0.1.nip.io'), false)
  assert.equal(isLoopbackHost('localhost-preview.example.test'), false)
})

test('isLoopbackHost detects other 127.0.0.0/8 addresses', () => {
  assert.equal(isLoopbackHost('127.0.0.2:4000'), true)
  assert.equal(isLoopbackHost('127.255.255.254'), true)
})

test('isLoopbackHost detects localhost with trailing dot', () => {
  assert.equal(isLoopbackHost('localhost.'), true)
  assert.equal(isLoopbackHost('localhost.:8443'), true)
})

test('isLoopbackHost returns false for undefined and empty', () => {
  assert.equal(isLoopbackHost(undefined), false)
  assert.equal(isLoopbackHost(''), false)
  assert.equal(isLoopbackHost(null), false)
})

// --- Unit tests for hasBrowserSignals ---

test('hasBrowserSignals detects Origin header', () => {
  assert.equal(hasBrowserSignals({ origin: 'https://preview.example.test' }), true)
})

test('hasBrowserSignals detects Sec-Fetch-Site header', () => {
  assert.equal(hasBrowserSignals({ 'sec-fetch-site': 'same-origin' }), true)
})

test('hasBrowserSignals detects Cookie header', () => {
  assert.equal(hasBrowserSignals({ cookie: 'session=opaque' }), true)
})

test('hasBrowserSignals returns false without browser headers', () => {
  assert.equal(hasBrowserSignals({ accept: 'application/json', host: '127.0.0.1:8080' }), false)
  assert.equal(hasBrowserSignals({}), false)
})

// --- Integration tests: loopback Host refusal on the gateway ---

async function listen(t, handler) {
  const calls = []
  const server = createServer(async (request, response) => {
    const body = []
    for await (const chunk of request) body.push(chunk)
    calls.push({ method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(body).toString() })
    await handler(request, response)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => server.close(resolve)))
  return { origin: 'http://127.0.0.1:' + server.address().port, calls }
}

const runId = '00000000000040008000000000000123'

async function publicGateway(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'registry-public-origin-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const publicOrigin = options.publicOriginOverride ?? 'https://preview.example.test'
  const issuer = await listen(t, (_request, response) => {
    response.writeHead(200, {
      'set-cookie': [
        '__Secure-rstack_dev_session_' + runId + '=opaque; Path=/_rstack/issuer; Secure; HttpOnly',
        'unrelated=opaque',
      ],
    }).end('ok')
  })
  const session = {
    async check() { return { kind: 'answer', response: new Response(null, { status: 401 }) } },
  }
  const gateway = await startPreviewGateway({
    origin: null, publicOrigin, issuerUpstream: issuer.origin, runId, publicDirectory: root,
    port: 0, productId: 'permits', breg: 'http://127.0.0.1:9',
    session,
    sessionProducts: { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' } },
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
    ...options,
  })
  t.after(() => gateway.close())
  return { gateway, issuer, publicOrigin }
}

// Use httpRequest for tests that need to control the Host header precisely.
// Node.js fetch does not allow overriding the Host header.
function send(origin, method, path, headers) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(origin + path, { method, headers }, response => {
      const chunks = []
      response.on('data', chunk => chunks.push(chunk))
      response.on('end', () => {
        resolve({
          status: response.statusCode,
          headers: response.headers,
          getSetCookie() { return response.headers['set-cookie'] ?? [] },
          body: Buffer.concat(chunks).toString(),
        })
      })
    })
    req.on('error', reject).end()
  })
}

test('loopback Host with browser Origin header is refused (421) when publicOrigin is set', async t => {
  const { gateway } = await publicGateway(t)
  const loopbackHost = new URL(gateway.origin).host
  const response = await send(gateway.origin, 'GET', '/some-page', {
    host: loopbackHost, origin: 'https://preview.example.test',
  })
  assert.equal(response.status, 421)
})

test('loopback Host with Sec-Fetch-Site header is refused (421)', async t => {
  const { gateway } = await publicGateway(t)
  const loopbackHost = new URL(gateway.origin).host
  const response = await send(gateway.origin, 'GET', '/some-page', {
    host: loopbackHost, 'sec-fetch-site': 'same-origin',
  })
  assert.equal(response.status, 421)
})

test('loopback Host with Cookie header is refused (421)', async t => {
  const { gateway } = await publicGateway(t)
  const loopbackHost = new URL(gateway.origin).host
  const response = await send(gateway.origin, 'GET', '/some-page', {
    host: loopbackHost, cookie: 'session=opaque',
  })
  assert.equal(response.status, 421)
})

test('loopback Host on /_rstack/issuer path is refused (421) even without browser headers', async t => {
  const { gateway } = await publicGateway(t)
  const loopbackHost = new URL(gateway.origin).host
  const response = await send(gateway.origin, 'GET', '/_rstack/issuer/authorize', {
    host: loopbackHost,
  })
  assert.equal(response.status, 421)
})

test('loopback Host on /session/ path is refused (421) even without browser headers', async t => {
  const { gateway } = await publicGateway(t)
  const loopbackHost = new URL(gateway.origin).host
  const response = await send(gateway.origin, 'GET', '/session/callback', {
    host: loopbackHost,
  })
  assert.equal(response.status, 421)
})

test('loopback Host on /session exact path is refused (421)', async t => {
  const { gateway } = await publicGateway(t)
  const loopbackHost = new URL(gateway.origin).host
  const response = await send(gateway.origin, 'GET', '/session', {
    host: loopbackHost,
  })
  assert.equal(response.status, 421)
})

test('loopback Host without browser signals on a non-sensitive path passes through', async t => {
  const { gateway } = await publicGateway(t)
  const loopbackHost = new URL(gateway.origin).host
  // A runner probe with no browser headers on a plain path passes. It may 404, but not 421.
  const response = await send(gateway.origin, 'GET', '/some-path', {
    host: loopbackHost,
  })
  assert.notEqual(response.status, 421)
})

test('public Host with browser signals passes through normally', async t => {
  const { gateway } = await publicGateway(t)
  // The public host is accepted; the session check decides the status (401 from our mock).
  const response = await send(gateway.origin, 'GET', '/some-page', {
    host: 'preview.example.test', origin: 'https://preview.example.test', 'registry-client': 'page',
  })
  assert.equal(response.status, 401)
})

test('publicOrigin on localhost still accepts the configured loopback Host', async t => {
  const { gateway } = await publicGateway(t, { publicOriginOverride: 'https://localhost:8443' })
  // The configured public Host is localhost:8443, which is loopback, but it
  // is the configured Host so the gateway must not refuse it.
  const response = await send(gateway.origin, 'GET', '/some-page', {
    host: 'localhost:8443', origin: 'https://localhost:8443', 'registry-client': 'page',
  })
  assert.equal(response.status, 401)
})

// --- Integration test: Set-Cookie relay validation ---

test('the issuer relay accepts a correctly attributed Set-Cookie on HTTPS', async t => {
  const { gateway } = await publicGateway(t)
  const response = await send(gateway.origin, 'GET', '/_rstack/issuer/authorize?state=fixture', {
    host: 'preview.example.test',
  })
  assert.equal(response.status, 200)
  assert.deepEqual(response.getSetCookie(),
    ['__Secure-rstack_dev_session_' + runId + '=opaque; Path=/_rstack/issuer; Secure; HttpOnly'])
})

test('the issuer relay rejects a Set-Cookie that lacks required attributes on HTTPS', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-public-origin-bad-cookie-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const publicOrigin = 'https://preview.example.test'
  // The mock issuer sends a cookie without HttpOnly.
  const issuer = await listen(t, (_request, response) => {
    response.writeHead(200, {
      'set-cookie': ['__Secure-rstack_dev_session_' + runId + '=opaque; Path=/_rstack/issuer; Secure'],
    }).end('ok')
  })
  const gateway = await startPreviewGateway({
    origin: null, publicOrigin, issuerUpstream: issuer.origin, runId, publicDirectory: root,
    port: 0, productId: 'permits', breg: 'http://127.0.0.1:9',
    session: { async check() { return { kind: 'answer', response: new Response(null, { status: 401 }) } } },
    sessionProducts: { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' } },
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => gateway.close())
  const response = await send(gateway.origin, 'GET', '/_rstack/issuer/authorize?state=fixture', {
    host: 'preview.example.test',
  })
  assert.equal(response.status, 200)
  // The malformed cookie is not relayed.
  assert.deepEqual(response.getSetCookie(), [])
})

test('the issuer relay rejects a Set-Cookie with Domain attribute on HTTPS', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-public-origin-domain-cookie-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const publicOrigin = 'https://preview.example.test'
  const issuer = await listen(t, (_request, response) => {
    response.writeHead(200, {
      'set-cookie': ['__Secure-rstack_dev_session_' + runId + '=opaque; Path=/_rstack/issuer; Secure; HttpOnly; Domain=example.test'],
    }).end('ok')
  })
  const gateway = await startPreviewGateway({
    origin: null, publicOrigin, issuerUpstream: issuer.origin, runId, publicDirectory: root,
    port: 0, productId: 'permits', breg: 'http://127.0.0.1:9',
    session: { async check() { return { kind: 'answer', response: new Response(null, { status: 401 }) } } },
    sessionProducts: { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' } },
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => gateway.close())
  const response = await send(gateway.origin, 'GET', '/_rstack/issuer/authorize?state=fixture', {
    host: 'preview.example.test',
  })
  assert.equal(response.status, 200)
  assert.deepEqual(response.getSetCookie(), [])
})

test('validIssuerSetCookie rejects obs-text NBSP and non-ASCII bytes in attributes and Path', () => {
  const prefix = '__Secure-rstack_dev_session_abc123='
  assert.equal(validIssuerSetCookie(prefix + 'opaque; Path=/_rstack/issuer; \u00a0Secure; \u00a0HttpOnly', prefix, true), false)
  assert.equal(validIssuerSetCookie(prefix + 'opaque; Path=\u00a0/_rstack/issuer; Secure; HttpOnly', prefix, true), false)
  assert.equal(validIssuerSetCookie(prefix + 'opaque; Path=/_rstack/issuer\u00a0; Secure; HttpOnly', prefix, true), false)
  assert.equal(validIssuerSetCookie(prefix + 'opaque; Path=/_rstack/issuer; Secure=1; HttpOnly', prefix, true), false)
  assert.equal(validIssuerSetCookie(prefix + 'opaque; Path=/_rstack/issuer; Secure; HttpOnly=1', prefix, true), false)
  assert.equal(validIssuerSetCookie(prefix + 'opaque; \tPath = \t/_rstack/issuer\t; \tSecure\t; \tHttpOnly\t', prefix, true), true)
})

test('isLoopbackHost rejects malformed hosts and accepts canonical and non-canonical IPv6 loopback', () => {
  assert.equal(isLoopbackHost('127.999.999.999'), false)
  assert.equal(isLoopbackHost('[::1]evil.example'), false)
  assert.equal(isLoopbackHost('127.0.0.1:notaport'), false)
  assert.equal(isLoopbackHost('localhost:foo:bar'), false)
  assert.equal(isLoopbackHost('[0:0:0:0:0:0:0:1]:4000'), true)
  assert.equal(isLoopbackHost('[::0:1]'), true)
})

test('WebSocket upgrade on devUi refuses a loopback Host with 421 and allows the configured public Host', async t => {
  const devUi = createServer((_request, response) => response.writeHead(200).end('ok'))
  devUi.on('upgrade', (_request, socket) => {
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n')
    socket.end()
  })
  devUi.listen(0, '127.0.0.1')
  await once(devUi, 'listening')
  t.after(() => new Promise(resolve => devUi.close(resolve)))
  const devUiUrl = new URL(`http://127.0.0.1:${devUi.address().port}`)

  const publicOrigin = 'https://preview.example.test'
  const gateway = await startPreviewGateway({
    origin: null, publicOrigin, devUiUrl, runId,
    port: 0, productId: 'permits', breg: 'http://127.0.0.1:9',
    session: { async check() { return { kind: 'allow' } } },
    sessionProducts: { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' } },
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => gateway.close())

  const gatewayUrl = new URL(gateway.origin)
  const rawUpgrade = hostHeader => new Promise((resolve, reject) => {
    const socket = netConnect(Number(gatewayUrl.port), gatewayUrl.hostname, () => {
      socket.write(
        'GET /ws HTTP/1.1\r\n'
        + `Host: ${hostHeader}\r\n`
        + `Origin: ${publicOrigin}\r\n`
        + 'Upgrade: websocket\r\n'
        + 'Connection: Upgrade\r\n'
        + `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\n`
        + 'Sec-WebSocket-Version: 13\r\n'
        + 'Sec-Fetch-Site: same-origin\r\n'
        + '\r\n',
      )
    })
    let data = ''
    socket.setEncoding('utf8')
    socket.on('data', chunk => {
      data += chunk
      if (data.includes('\r\n')) {
        socket.destroy()
        resolve(data.split('\r\n')[0])
      }
    })
    socket.on('end', () => resolve(data.split('\r\n')[0]))
    socket.on('error', reject)
  })

  const refused = await rawUpgrade(gatewayUrl.host)
  assert.match(refused, /^HTTP\/1\.1 421 /)

  const allowed = await rawUpgrade('preview.example.test')
  assert.match(allowed, /^HTTP\/1\.1 101 /)
})
