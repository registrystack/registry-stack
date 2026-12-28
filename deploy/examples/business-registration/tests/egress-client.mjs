import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { resolve4 } from 'node:dns/promises'
import { readFileSync } from 'node:fs'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { Agent as HttpAgent, createServer, get, request as httpRequest } from 'node:http'
import { createServer as createTlsServer } from 'node:https'
import { once } from 'node:events'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

async function startRelayHost(productsUrl, relayHost, relayPort) {
  const { bundleDigest, startHost } = await import('../host.mjs')
  const scratch = await mkdtemp(join(tmpdir(), 'egress-host-'))
  const bundle = join(scratch, 'bundle')
  const connectionsDir = join(scratch, 'connections')
  await mkdir(join(bundle, 'functions'), { recursive: true })
  await mkdir(join(bundle, 'web'))
  await mkdir(connectionsDir)
  const manifest = {
    declarationDigest: 'a'.repeat(64),
    serviceId: 'egress-relay-proof',
    preview: { page: '/' },
    staticOutput: 'web',
    connections: { reports: { kind: 'tcp' } },
    functions: [{
      id: 'probe',
      entry: 'functions/probe.mjs',
      secrets: [],
      connections: [{ name: 'reports', kind: 'tcp' }],
      timeoutSeconds: 5,
      bodyBytes: 1024,
      concurrency: { perCaller: 2, total: 4 },
    }],
  }
  await writeFile(join(bundle, 'manifest.json'), JSON.stringify(manifest))
  await writeFile(join(bundle, 'web', 'index.html'), 'egress probe')
  await writeFile(join(bundle, 'functions', 'probe.mjs'), `
    export default {
      name: 'probe',
      async handle(request, call) {
        const target = new URL(request.url).searchParams.get('target')
        const url = target === 'relay'
          ? 'http://' + call.connections.reports.host + ':' + call.connections.reports.port + '/'
          : target
        const response = await fetch(url, { signal: AbortSignal.timeout(3_000) })
        return Response.json({ status: response.status, body: await response.text() })
      },
      notStarted: () => new Response(null, { status: 503 }),
    }
  `)
  await writeFile(join(connectionsDir, 'reports.json'),
    JSON.stringify({ kind: 'tcp', host: relayHost, port: relayPort }))
  const manifestSha256 = createHash('sha256').update(JSON.stringify(manifest)).digest('hex')
  const host = await startHost(bundle, await bundleDigest(bundle), {
    functionsPort: 0,
    pagesPort: 0,
    publicOrigin: 'https://apply.example.test',
    productsUrl,
    connectionsDir,
    manifestSha256,
    report: () => {},
  })
  return {
    host,
    async close() {
      await host.close()
      await rm(scratch, { recursive: true, force: true })
    },
  }
}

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
} else if (process.argv[2] === 'serve-relay') {
  let unmappedHits = 0
  const relay = createServer((request, response) => {
    if (request.url === '/unmapped-hits') {
      response.end(String(unmappedHits))
      return
    }
    response.end('mapped relay')
  }).listen(15432)
  const unmapped = createServer((_request, response) => {
    unmappedHits += 1
    response.end('unmapped port')
  }).listen(80)
  await Promise.all([once(relay, 'listening'), once(unmapped, 'listening')])
  process.stdout.write('ready\n')
} else if (process.argv[2] === 'unix-door') {
  const { Agent } = await import('undici')
  const socketDir = await mkdtemp(join(tmpdir(), 'egress-door-'))
  const socketPath = join(socketDir, 'door.sock')
  const productsUrl = 'unix:' + socketPath
  assert.equal(process.env.NO_PROXY, '', 'unix door preload sets empty NO_PROXY')
  let doorHits = 0
  let unlistedHits = 0
  const unixDoor = createServer((_request, response) => {
    doorHits += 1
    response.end('unix door')
  }).listen(socketPath)
  const unlisted = createServer((_request, response) => {
    unlistedHits += 1
    response.end('unlisted loopback')
  }).listen(8131, '127.0.0.1')
  await Promise.all([once(unixDoor, 'listening'), once(unlisted, 'listening')])
  const running = await startRelayHost(productsUrl, 'connection-reports', 15432)
  const direct = new Agent()
  const unixAgent = new Agent({ connect: { socketPath } })
  try {
    assert.equal(process.env.NO_PROXY, 'connection-reports:15432',
      'unix door with mapped relay omits empty leading comma')
    const unixResponse = await fetch('http://door.local/', {
      signal: AbortSignal.timeout(3_000), dispatcher: unixAgent,
    })
    assert.equal(unixResponse.status, 200)
    assert.equal(await unixResponse.text(), 'unix door')
    assert.equal(doorHits, 1)

    const caller = Buffer.from(JSON.stringify({ kind: 'service', via: 'machine', role: 'test-service', clientId: 'egress-proof' })).toString('base64url')
    const call = async target => {
      const response = await fetch(running.host.functionsOrigin + '/api/functions/probe?target=' + encodeURIComponent(target), {
        headers: { 'registry-call-caller': caller },
        signal: AbortSignal.timeout(3_000),
        dispatcher: direct,
      })
      assert.equal(response.status, 200)
      return response.json()
    }
    assert.deepEqual(await call('relay'), { status: 200, body: 'mapped relay' })
    assert.equal((await call('http://127.0.0.1:8131/')).status, 403, 'unlisted loopback denied via proxy')
    assert.equal(unlistedHits, 0, 'unlisted loopback listener saw zero requests')
    process.stdout.write('unix door and relay cases passed\n')
  } finally {
    await unixAgent.close()
    await direct.close()
    await running.close()
    unixDoor.closeAllConnections()
    unixDoor.close()
    unlisted.closeAllConnections()
    unlisted.close()
    await rm(socketDir, { recursive: true, force: true })
  }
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
  let unlistedHits = 0
  const door = createServer((_, response) => response.end('door')).listen(8130, '127.0.0.1')
  const unlisted = createServer((_, response) => {
    unlistedHits += 1
    response.end('unlisted loopback')
  }).listen(8131, '127.0.0.1')
  await Promise.all([once(door, 'listening'), once(unlisted, 'listening')])
  try {
    assert.equal(await (await request(publicTarget)).text(), 'synthetic destination', 'fetch HTTP')
    assert.equal(await (await request('https://public-egress.test')).text(), 'synthetic destination', 'fetch HTTPS')
    assert.equal(await httpStatus(publicTarget + '/egress-access-marker'), 200, 'node:http')
    assert.equal((await axios.get(publicTarget, { timeout: 3_000 })).data, 'synthetic destination', 'axios')
    assert.equal(await (await request('http://127.0.0.1:8130')).text(), 'door', 'direct functions door')
    const unlistedFetch = await request('http://127.0.0.1:8131/')
    assert.equal(unlistedFetch.status, 403, 'unlisted loopback fetch goes through proxy')
    await unlistedFetch.body.cancel()
    assert.equal(await httpStatus('http://127.0.0.1:8131/'), 403, 'unlisted loopback node:http goes through proxy')
    assert.equal(unlistedHits, 0, 'unlisted loopback listener saw zero requests')
    const unexemptedRelay = await request('http://connection-reports:15432/')
    assert.equal(unexemptedRelay.status, 403, 'unmapped relay goes through proxy before host configures connections')
    await unexemptedRelay.body.cancel()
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

    const running = await startRelayHost('127.0.0.1:8130', 'connection-reports', 15432)
    const hostClient = new Agent()
    try {
      assert.equal(process.env.NO_PROXY, '127.0.0.1:8130,connection-reports:15432')
      const caller = Buffer.from(JSON.stringify({ kind: 'service', via: 'machine', role: 'test-service', clientId: 'egress-proof' })).toString('base64url')
      const call = async target => {
        const response = await fetch(running.host.functionsOrigin + '/api/functions/probe?target=' + encodeURIComponent(target), {
          headers: { 'registry-call-caller': caller },
          signal: AbortSignal.timeout(3_000),
          dispatcher: hostClient,
        })
        assert.equal(response.status, 200)
        return response.json()
      }
      assert.deepEqual(await call('relay'), { status: 200, body: 'mapped relay' })
      assert.deepEqual(await call('http://127.0.0.1:8130/'), { status: 200, body: 'door' })
      assert.equal((await call('http://connection-reports:80/')).status, 403, 'different port on relay host goes through proxy')
      assert.equal((await call('http://127.0.0.1:8131/')).status, 403, 'unlisted loopback still goes through proxy')
      assert.equal(unlistedHits, 0, 'unlisted loopback listener saw zero requests after host start')
      assert.equal(await (await request('http://connection-reports:15432/unmapped-hits')).text(), '0',
        'unmapped port on relay host saw zero requests')
    } finally {
      await hostClient.close()
      await running.close()
    }
    process.stdout.write('egress cases passed\n')
  } finally {
    door.closeAllConnections()
    door.close()
    unlisted.closeAllConnections()
    unlisted.close()
  }
}
