import assert from 'node:assert/strict'
import { createServer, request } from 'node:http'
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { test } from 'node:test'
import { startApplicationUi } from '../application-ui.mjs'

async function upstream(t, handler, upgrade) {
  const server = createServer(handler)
  if (upgrade) server.on('upgrade', upgrade)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  return new URL('http://127.0.0.1:' + server.address().port)
}

test('application UI separates page credentials from the host and preserves application writes', async t => {
  const frontendRequests = []
  const frontend = await upstream(t, (req, res) => {
    frontendRequests.push({ path: req.url, credentials: Boolean(req.headers.cookie || req.headers.authorization) })
    res.setHeader('Content-Type', 'application/json')
    res.setHeader('Set-Cookie', 'from-frontend=no')
    res.setHeader('Service-Worker-Allowed', '/')
    res.setHeader('Clear-Site-Data', '"cookies"')
    res.end('{"fixture":"frontend"}')
  })
  const applicationRequests = []
  const application = await upstream(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    applicationRequests.push({ path: req.url, host: req.headers.host, origin: req.headers.origin, cookie: req.headers.cookie, body })
    res.setHeader('Content-Type', 'application/json')
    res.setHeader('Set-Cookie', ['one=1', 'two=2'])
    res.end('{"fixture":"application"}')
  }, (req, socket) => {
    assert.equal(req.headers.host, new URL(proxy.origin).host)
    assert.equal(req.headers.origin, proxy.origin)
    assert.equal(req.headers.cookie, 'synthetic=yes')
    const accept = createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.end('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n')
  })
  const proxy = await startApplicationUi({
    port: 0, application, frontend: new URL('/staff/', frontend),
    callbackPath: '/staff/callback', healthPath: '/health',
  })
  t.after(proxy.close)
  const origin = proxy.origin
  const headers = { Cookie: 'synthetic=yes', Authorization: 'Bearer fixture', Origin: origin }
  const page = await fetch(origin + '/staff/page?value=1', { headers })
  assert.equal(page.headers.get('content-type'), 'application/json')
  assert.deepEqual(await page.json(), { fixture: 'frontend' })
  assert.deepEqual(frontendRequests, [{ path: '/staff/page?value=1', credentials: false }])
  assert.deepEqual(page.headers.getSetCookie(), [])
  assert.equal(page.headers.get('service-worker-allowed'), null)
  assert.equal(page.headers.get('clear-site-data'), null)
  for (const path of ['/staffing', '/staff/callback?code=fixture', '/api/records', '/session/sign-in', '/health']) {
    const response = await fetch(origin + path, { headers })
    assert.equal(response.headers.get('content-type'), 'application/json')
    assert.deepEqual(await response.json(), { fixture: 'application' })
    assert.deepEqual(applicationRequests.at(-1), { path, host: new URL(origin).host, origin, cookie: 'synthetic=yes', body: '' })
    assert.deepEqual(response.headers.getSetCookie(), ['one=1', 'two=2'])
  }
  const write = await fetch(origin + '/staff/action', { method: 'POST', headers, body: 'synthetic write' })
  assert.deepEqual(await write.json(), { fixture: 'application' })
  assert.deepEqual(applicationRequests.at(-1), {
    path: '/staff/action', host: new URL(origin).host, origin, cookie: 'synthetic=yes', body: 'synthetic write',
  })
  const upgrade = (path, originHeader) => new Promise((resolve, reject) => {
    const pending = request(origin + path, { headers: {
      ...headers, Origin: originHeader, Connection: 'Upgrade', Upgrade: 'websocket',
      'Sec-WebSocket-Key': randomBytes(16).toString('base64'), 'Sec-WebSocket-Version': '13',
    } }, response => {
      response.resume()
      resolve(response.statusCode)
    })
    pending.on('upgrade', (response, socket) => {
      socket.destroy()
      resolve(response.statusCode)
    })
    pending.on('error', reject)
    pending.end()
  })
  assert.equal(await upgrade('/staff/hmr', 'https://foreign.example'), 403)
  assert.equal(await upgrade('/app-socket', origin), 101)
})


test('application UI refuses root and reserved page prefixes', async () => {
  const application = new URL('http://127.0.0.1:8000')
  for (const path of ['/', '/api/ui/', '/session/', '/registry/', '/_rstack/']) {
    await assert.rejects(startApplicationUi({ port: 0, application, frontend: new URL(path, application) }), /dedicated page path/u)
  }
})
