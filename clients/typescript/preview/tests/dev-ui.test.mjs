import { strict as assert } from 'node:assert'
import { createServer, request } from 'node:http'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startPreviewGateway } from '../gateway.mjs'
import { livenessLimit } from './preview-process.mjs'

async function listen(t, server) {
  const sockets = new Set()
  server.on('connection', socket => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => {
    server.close(resolve)
    for (const socket of sockets) socket.destroy()
  }))
  return 'http://127.0.0.1:' + server.address().port
}

// A Session test double: every request arrives as the one signed-in person,
// and Session's check supplies that person's product bearer.
function signedIn(actor) {
  return {
    async check() { return { kind: 'allow', headers: new Headers({ authorization: 'Bearer actor-' + actor }) } },
    accessActor() { return { actor, profile: null } },
  }
}

function gatewayOptions(breg, overrides) {
  return {
    port: 0, productId: 'registry', breg, session: signedIn('a'),
    preview: { page: '/', functions: [], actors: { a: { breg: { get: ['/v1/items'] } }, b: { breg: { get: ['/v1/items'] } } } },
    ...overrides,
  }
}

async function start(t, options) {
  const gateway = await startPreviewGateway(options)
  t.after(() => gateway.close())
  return gateway
}

function pageRequest(origin, path, { method = 'GET', headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const req = request(origin, { method, path, headers }, res => {
      const chunks = []
      res.on('data', chunk => chunks.push(chunk))
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }))
      res.on('error', reject)
    })
    req.on('error', reject).setTimeout(2000, () => req.destroy(new Error('Page request timed out.'))).end()
  })
}

const browserHeaders = {
  authorization: 'Bearer from-browser', cookie: 'registry-session=browser-cookie',
  forwarded: 'host=wrong.invalid', 'x-forwarded-host': 'wrong.invalid',
  'registry-client': 'page', 'registry-call-caller': 'forged', 'registry-source-profile': 'forged',
  connection: 'keep-alive, accept-language', 'accept-language': 'private',
}

test('two preview origins stream pages and framework assets from one pinned UI server', async t => {
  const pages = []
  const upstream = await listen(t, createServer((req, res) => {
    pages.push({ url: req.url, method: req.method, headers: req.headers })
    if (req.url === '/redirect') {
      res.writeHead(307, { location: 'http://' + req.headers.host + '/staff/?one=two#content' }).end()
      return
    }
    res.writeHead(200, { 'content-type': 'text/html', etag: '"dev"' })
    res.write('dev ')
    res.end('page')
  }))
  const products = []
  const product = await listen(t, createServer((req, res) => {
    products.push(req.headers.authorization)
    res.end('product')
  }))
  const devUiUrl = new URL(upstream + '/staff/')
  const a = await start(t, gatewayOptions(product, { devUiUrl }))
  const b = await start(t, gatewayOptions(product, { devUiUrl, session: signedIn('b') }))

  const root = await pageRequest(a.origin, '/', { headers: browserHeaders })
  assert.equal(root.body, 'dev page')
  assert.equal(root.headers['content-security-policy'], undefined)
  assert.equal(root.headers.etag, '"dev"')
  assert.equal((await pageRequest(b.origin, '/staff/@vite/client?v=one%2Ftwo')).body, 'dev page')
  const head = await pageRequest(b.origin, '/staff/src/page.ts', { method: 'HEAD' })
  assert.equal(head.status, 200)
  assert.equal(head.body, '')
  assert.deepEqual(pages.map(page => page.url), ['/staff/', '/staff/@vite/client?v=one%2Ftwo', '/staff/src/page.ts'])
  assert.equal(pages[2].method, 'HEAD')
  assert.equal(pages[0].headers.host, new URL(upstream).host)
  for (const name of Object.keys(browserHeaders).filter(name => name !== 'connection')) {
    assert.equal(pages[0].headers[name], undefined, name)
  }
  assert.equal((await pageRequest(a.origin, '/', { headers: { host: new URL(b.origin).host } })).status, 403)
  assert.equal((await pageRequest(a.origin, '/', { headers: ['Host', new URL(a.origin).host, 'Host', new URL(a.origin).host] })).status, 403)
  for (const path of ['/api/unknown', '/registry/unknown', '/_rstack/unknown', '//wrong.invalid/staff/']) {
    assert.equal((await pageRequest(a.origin, path)).status >= 400, true, path)
  }
  assert.equal((await pageRequest(a.origin, '/staff', { method: 'POST' })).status, 403)
  const api = '/registry/registry/v1/items'
  assert.equal((await pageRequest(a.origin, api)).status, 403)
  assert.equal((await pageRequest(a.origin, api, { headers: { 'registry-client': 'page', origin: b.origin } })).status, 403)
  assert.equal((await pageRequest(a.origin, api, { headers: { 'registry-client': 'page', host: new URL(b.origin).host } })).status, 403)
  for (const actor of [a, b]) {
    const response = await pageRequest(actor.origin, api, {
      headers: { 'registry-client': 'page', origin: actor.origin, authorization: 'Bearer from-browser' },
    })
    assert.equal(response.body, 'product')
  }
  assert.deepEqual(products, ['Bearer actor-a', 'Bearer actor-b'])
  assert.equal(pages.length, 3)
  const redirect = await pageRequest(a.origin, '/redirect')
  assert.equal(redirect.status, 307)
  assert.equal(redirect.headers.location, a.origin + '/staff/?one=two#content')
})

test('the dev page response reaches the browser before the upstream finishes', { timeout: livenessLimit }, async t => {
  let upstreamResponse
  const upstream = await listen(t, createServer((req, res) => {
    upstreamResponse = res
    res.writeHead(200, {
      'content-type': 'text/plain', connection: 'close, x-private', 'x-private': 'hop', 'set-cookie': 'registry-session=dev',
    })
    res.write('first ')
  }))
  const gateway = await start(t, gatewayOptions(upstream, { devUiUrl: new URL(upstream) }))
  const response = await new Promise((resolve, reject) => {
    request(gateway.origin, resolve).once('error', reject).end()
  })
  assert.equal(response.headers['x-private'], undefined)
  assert.equal(response.headers['set-cookie'], undefined)
  const chunks = response.iterator()
  assert.equal((await chunks.next()).value.toString(), 'first ')
  upstreamResponse.end('last')
  assert.equal((await chunks.next()).value.toString(), 'last')
  assert.equal((await chunks.next()).done, true)
})

function upgrade(origin, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = request(origin, { path, headers: {
      ...browserHeaders, connection: 'Upgrade, accept-language', upgrade: 'websocket',
      'sec-websocket-key': randomBytes(16).toString('base64'), 'sec-websocket-version': '13',
      'sec-websocket-protocol': 'vite-hmr', origin, ...headers,
    } })
    req.on('response', res => {
      res.resume()
      resolve({ status: res.statusCode })
    })
    req.on('upgrade', (res, socket, head) => resolve({ status: res.statusCode, socket, head, headers: res.headers }))
    req.on('error', reject).setTimeout(livenessLimit, () => req.destroy(new Error('Upgrade timed out.'))).end()
  })
}

test('page WebSocket upgrades bind Host and Origin and carry HMR traffic both ways', { timeout: livenessLimit }, async t => {
  const seen = []
  const server = createServer()
  server.on('upgrade', (req, socket) => {
    seen.push({ path: req.url, headers: req.headers })
    socket.on('error', error => assert.fail(error.message))
    const accept = createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'
      + 'Sec-WebSocket-Accept: ' + accept + '\r\nSec-WebSocket-Protocol: vite-hmr\r\n\r\n')
    socket.on('data', data => socket.write(data))
  })
  const upstream = await listen(t, server)
  const options = gatewayOptions(upstream, { devUiUrl: new URL(upstream + '/staff/') })
  const a = await start(t, options)
  const b = await start(t, options)
  for (const [path, headers] of [
    ['/staff/', { origin: b.origin }], ['/staff/', { origin: '' }],
    ['/staff/', { host: new URL(b.origin).host }], ['/staff/', { origin: a.origin + '/' }],
    ['/staff/', { origin: [a.origin, a.origin] }],
    ['/registry/registry/v1/items', {}], ['/api/functions/test', {}], ['/_rstack/actor', {}],
  ]) assert.equal((await upgrade(a.origin, path, headers)).status, 403)
  assert.deepEqual(seen, [])

  for (const actor of [a, b]) {
    const { status, socket, headers } = await upgrade(actor.origin, '/staff/?token=dev')
    assert.equal(status, 101)
    t.after(() => socket.destroy())
    assert.equal(headers['sec-websocket-protocol'], 'vite-hmr')
    if (actor === a) {
      // The gateway's ordinary HTTP transport times out after 15 seconds.
      await delay(15200)
      assert.equal(socket.destroyed, false)
    }
    const data = new Promise((resolve, reject) => {
      socket.once('data', resolve).once('error', reject)
      socket.once('end', () => reject(new Error('HMR socket closed before echoing the frame.')))
    })
    socket.write(Buffer.from([0x81, 0x80, 1, 2, 3, 4]))
    assert.deepEqual(await data, Buffer.from([0x81, 0x80, 1, 2, 3, 4]))
    socket.destroy()
  }
  assert.deepEqual(seen.map(call => call.headers.origin), [a.origin, b.origin])
  for (const call of seen) {
    assert.equal(call.path, '/staff/?token=dev')
    assert.equal(call.headers.host, new URL(upstream).host)
    for (const name of Object.keys(browserHeaders).filter(name => name !== 'connection')) {
      assert.equal(call.headers[name], undefined, name)
    }
  }
})

test('invalid configured dev UI URLs are refused before binding', async () => {
  for (const devUiUrl of [
    'not a URL', 'http:/127.0.0.1:8000', 'http://example.test:8000/',
    new URL('http://127.example.test:8000/'), new URL('https://localhost:8000/'), new URL('http://user:pass@127.0.0.1:8000/'),
    new URL('http://127.0.0.1:8000/%zz'), new URL('http://127.0.0.1:8000/?query'), new URL('http://127.0.0.1:8000/#fragment'),
  ]) {
    await assert.rejects(startPreviewGateway(gatewayOptions('http://127.0.0.1:8000', { devUiUrl })), /local dev UI URL/u)
  }
})

test('without a dev UI URL the gateway keeps the built page policy and path checks', async t => {
  const publicDirectory = await mkdtemp(join(tmpdir(), 'preview-built-ui-'))
  t.after(() => rm(publicDirectory, { recursive: true }))
  await writeFile(join(publicDirectory, 'index.html'), 'built')
  const gateway = await start(t, gatewayOptions('http://127.0.0.1:8000', { publicDirectory }))
  const page = await pageRequest(gateway.origin, '/')
  assert.equal(page.body, 'built')
  assert.equal(page.headers['content-security-policy'], "default-src 'self'; base-uri 'none'; frame-ancestors 'none'")
  assert.equal((await pageRequest(gateway.origin, '/@vite/client')).status, 404)
})
