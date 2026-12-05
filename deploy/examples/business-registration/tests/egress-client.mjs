import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, get } from 'node:http'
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
  const door = createServer((_, response) => response.end('door')).listen(8130, '127.0.0.1')
  await once(door, 'listening')
  try {
    assert.equal(await (await request(publicTarget)).text(), 'synthetic destination', 'fetch HTTP')
    assert.equal(await (await request('https://public-egress.test')).text(), 'synthetic destination', 'fetch HTTPS')
    assert.equal(await httpStatus(publicTarget), 200, 'node:http')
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
    for (const url of ['http://blocked.private.test/', 'http://mixed.public.test/', 'http://169.254.169.254/', publicTarget + '/redirect',
      'http://127.0.0.1:80/', 'http://allowed.private.test:443/']) {
      const response = await request(url)
      assert.equal(response.status, 403, url)
      await response.body.cancel()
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
