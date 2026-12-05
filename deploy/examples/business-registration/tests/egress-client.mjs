import assert from 'node:assert/strict'
import { resolve4 } from 'node:dns/promises'
import { readFileSync } from 'node:fs'
import { Agent as HttpAgent, createServer, get, request as httpRequest } from 'node:http'
import { createServer as createTlsServer } from 'node:https'
import { once } from 'node:events'

if (process.argv[2] === 'serve') {
  const answer = (request, response) => {
    if (request.url === '/redirect') {
      response.writeHead(302, { location: 'http://blocked.private.test/' }).end()
      return
    }
    response.end('synthetic destination')
  }
  const http = createServer(answer).listen(80)
  const https = createTlsServer({
    key: readFileSync('/tls/key.pem'), cert: readFileSync('/tls/cert.pem'),
  }, answer).listen(443)
  await Promise.all([once(http, 'listening'), once(https, 'listening')])
  process.stdout.write('ready\n')
} else {
  assert.throws(() => readFileSync('/tls/key.pem'), { code: 'ENOENT' },
    'the HTTPS client receives only the public certificate')
  const { default: axios } = await import('axios')
  const { Agent } = await import('undici')
  const publicTarget = 'http://public-egress.test'
  const request = url => fetch(url, { signal: AbortSignal.timeout(3_000) })
  const httpStatus = url => new Promise((resolve, reject) => {
    const sending = get(url, { signal: AbortSignal.timeout(3_000) }, response => {
      response.resume()
      resolve(response.statusCode)
    })
    sending.once('error', reject)
  })
  const proxy = new URL(process.env.REGISTRY_FUNCTIONS_EGRESS_PROXY)
  const connectStatus = target => new Promise((resolve, reject) => {
    const sending = httpRequest(proxy, {
      agent: new HttpAgent(), method: 'CONNECT', path: target,
      headers: { host: target }, signal: AbortSignal.timeout(3_000),
    })
    sending.once('connect', (response, socket) => {
      socket.destroy()
      resolve(response.statusCode)
    })
    sending.once('error', reject)
    sending.end()
  })
  const literalStatus = target => new Promise((resolve, reject) => {
    const sending = httpRequest(proxy, {
      agent: new HttpAgent(), path: `http://${target}/`,
      headers: { host: target }, signal: AbortSignal.timeout(3_000),
    }, response => {
      response.resume()
      resolve(response.statusCode)
    })
    sending.once('error', reject)
    sending.end()
  })
  const door = createServer((_, response) => response.end('door')).listen(8130, '127.0.0.1')
  await once(door, 'listening')
  try {
    assert.equal(await (await request(publicTarget)).text(), 'synthetic destination', 'fetch HTTP')
    assert.equal(await (await request('https://public-egress.test')).text(), 'synthetic destination', 'fetch HTTPS')
    assert.equal(await httpStatus(publicTarget + '/egress-access-marker'), 200, 'node:http')
    assert.equal((await axios.get(publicTarget, { timeout: 3_000 })).data, 'synthetic destination', 'axios')
    assert.equal(await (await request('http://127.0.0.1:8130')).text(), 'door', 'direct functions door')
    const direct = new Agent()
    try {
      await assert.rejects(() => fetch('http://203.0.113.10', {
        signal: AbortSignal.timeout(2_000), dispatcher: direct,
      }), 'explicit direct connection has no route')
    } finally {
      await direct.close()
    }
    await assert.rejects(() => resolve4('example.com'), 'external DNS has no route from the function network')
    const deniedTunnels = ['blocked.private.test:443', 'public-egress.test:8443']
    if (process.argv[2] === 'allow-private') deniedTunnels.push('allowed.private.test:443')
    for (const target of deniedTunnels) {
      assert.equal(await connectStatus(target), 403, target)
    }
    const denied = ['http://blocked.private.test/', 'http://mixed.public.test/', 'http://169.254.169.254/',
      'http://168.63.129.16/', 'http://[64:ff9b::a9fe:a9fe]/', 'http://[2002:a9fe:a9fe::]/',
      publicTarget + '/redirect', 'http://127.0.0.1:80/']
    const statuses = await Promise.all(denied.map(async url => {
      const response = await request(url)
      await response.body.cancel()
      return [url, response.status]
    }))
    assert.deepEqual(statuses, denied.map(url => [url, 403]))
    for (const target of [
      '172.16.0.1', '192.168.0.1', '100.64.0.1',
      '[fd00::1]', '[fe80::1]', '[::ffff:172.16.0.1]', '[::ffff:169.254.169.254]', '[::ffff:0:a9fe:a9fe]',
      '2130706433', '0x7f000001',
    ]) {
      assert.equal(await literalStatus(target), 403, target)
    }
    const allowed = await request('http://allowed.private.test/')
    assert.equal(allowed.status, process.argv[2] === 'allow-private' ? 200 : 403, 'private exception')
    await allowed.body.cancel()
    process.stdout.write('egress cases passed\n')
  } finally {
    door.closeAllConnections()
    door.close()
  }
}
