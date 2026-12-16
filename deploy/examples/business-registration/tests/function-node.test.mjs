import { execFile, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import assert from 'node:assert/strict'
import test from 'node:test'
import connectionLiterals from './connection-literals.json' with { type: 'json' }
import { bundleDigest } from '../host.mjs'

const execFileAsync = promisify(execFile)

const preload = fileURLToPath(new URL('../egress-fetch.mjs', import.meta.url))
const preloadUrl = pathToFileURL(preload).href

function run(address, proxy = 'http://egress:3128', extraEnv = {}) {
  return spawnSync(process.execPath, [
    '--import', preload, '-e',
    'console.log(JSON.stringify([process.env.HTTP_PROXY, process.env.HTTPS_PROXY, process.env.NO_PROXY, process.env.http_proxy, process.env.https_proxy, process.env.no_proxy]))',
  ], {
    env: {
      ...process.env,
      http_proxy: 'http://ignored.example.test:3128',
      https_proxy: 'http://ignored.example.test:3128',
      no_proxy: 'operator.example.test',
      HTTP_PROXY: 'http://ignored.example.test:3128',
      HTTPS_PROXY: 'http://ignored.example.test:3128',
      NO_PROXY: 'operator.example.test',
      REGISTRY_FUNCTIONS_EGRESS_PROXY: proxy,
      REGISTRY_FUNCTIONS_PRODUCTS_URL: address,
      ...extraEnv,
    },
    encoding: 'utf8',
  })
}

test('PF-8 refuses a bracketed IPv6 products door and preserves valid proxy exemptions', () => {
  for (const address of ['[::1]', '[::1]:8130']) {
    const result = run(address)
    assert.notEqual(result.status, 0)
    assert.equal(result.stdout, '')
    assert.match(result.stderr, /use a name or an IPv4 address/)
  }

  for (const [address, exemption] of [
    ['127.0.0.1:8130', '127.0.0.1:8130'],
    ['door.example.test:8130', 'door.example.test:8130'],
    ['unix:/run/door.sock', ''],
  ]) {
    const result = run(address)
    assert.equal(result.status, 0, result.stderr)
    assert.equal(result.stderr, '')
    assert.deepEqual(JSON.parse(result.stdout), ['http://egress:3128', 'http://egress:3128', exemption, null, null, null])
  }
})

test('the preload accepts a host with no proxy and refuses a proxy with a path', () => {
  const local = run('127.0.0.1:8130', '')
  assert.equal(local.status, 0, local.stderr)
  assert.equal(JSON.parse(local.stdout)[3], 'http://ignored.example.test:3128')
  const invalid = run('127.0.0.1:8130', 'http://egress:3128/path')
  assert.notEqual(invalid.status, 0)
  assert.match(invalid.stderr, /HTTP or HTTPS origin/)
})

test('mapped connection relays are exempted alongside the door, deduplicated, and ignore operator proxy env', () => {
  const script = `
    import { configureEgressProxy } from ${JSON.stringify(preloadUrl)}
    const relays = JSON.parse(process.argv[1])
    configureEgressProxy(relays)
    console.log(JSON.stringify({
      HTTP_PROXY: process.env.HTTP_PROXY,
      HTTPS_PROXY: process.env.HTTPS_PROXY,
      NO_PROXY: process.env.NO_PROXY,
      http_proxy: process.env.http_proxy ?? null,
      https_proxy: process.env.https_proxy ?? null,
      no_proxy: process.env.no_proxy ?? null,
    }))
  `
  for (const [door, relays, expectedNoProxy] of [
    ['127.0.0.1:8130', ['connection-reports:15432', 'connection-ledger:15432', 'connection-reports:15432'],
      '127.0.0.1:8130,connection-reports:15432,connection-ledger:15432'],
    ['door.example.test:8130', ['door.example.test:8130', 'connection-reports:15432'],
      'door.example.test:8130,connection-reports:15432'],
    ['unix:/run/door.sock', ['connection-reports:15432', 'connection-ledger:15432'],
      'connection-reports:15432,connection-ledger:15432'],
    ['unix:/run/door.sock', [], ''],
  ]) {
    const result = spawnSync(process.execPath, [
      '--import', preload, '--input-type=module', '-e', script, JSON.stringify(relays),
    ], {
      env: {
        ...process.env,
        http_proxy: 'http://ignored.example.test:3128',
        https_proxy: 'http://ignored.example.test:3128',
        no_proxy: '127.0.0.1:8131,ignored.example.test',
        HTTP_PROXY: 'http://ignored.example.test:3128',
        HTTPS_PROXY: 'http://ignored.example.test:3128',
        NO_PROXY: '127.0.0.1:8131,ignored.example.test',
        REGISTRY_FUNCTIONS_EGRESS_PROXY: 'http://egress:3128',
        REGISTRY_FUNCTIONS_PRODUCTS_URL: door,
      },
      encoding: 'utf8',
    })
    assert.equal(result.status, 0, result.stderr)
    assert.equal(result.stderr, '')
    assert.deepEqual(JSON.parse(result.stdout), {
      HTTP_PROXY: 'http://egress:3128',
      HTTPS_PROXY: 'http://egress:3128',
      NO_PROXY: expectedNoProxy,
      http_proxy: null,
      https_proxy: null,
      no_proxy: null,
    })
  }
})

test('configureEgressProxy refuses bracketed IPv6, loopback, link-local, metadata, and malformed relay exemptions', () => {
  const script = `
    import { configureEgressProxy } from ${JSON.stringify(preloadUrl)}
    configureEgressProxy([process.argv[1]])
  `
  for (const invalid of [
    '[::1]:15432',
    '127.0.0.1:8131',
    '127.0.0.2:15432',
    '0.0.0.0:15432',
    'localhost:8131',
    'api.localhost:8131',
    '169.254.169.254:80',
    '168.63.129.16:80',
    '100.100.100.200:80',
    'metadata:80',
    'metadata.google.internal:80',
    '2130706433:80',
    '0x7f000001:80',
    '0x7f.0x1:80',
    '127.0.0.0x1:80',
    '169.254.169.0xfe:80',
    '127.0.0.0x:80',
    '0x:80',
    'connection-reports',
    'connection-reports:0',
    'connection-reports:65536',
    'connection-reports:015432',
    'connection-reports:15432,127.0.0.1:8131',
  ]) {
    const result = spawnSync(process.execPath, [
      '--import', preload, '--input-type=module', '-e', script, invalid,
    ], {
      env: {
        ...process.env,
        REGISTRY_FUNCTIONS_EGRESS_PROXY: 'http://egress:3128',
        REGISTRY_FUNCTIONS_PRODUCTS_URL: '127.0.0.1:8130',
      },
      encoding: 'utf8',
    })
    assert.notEqual(result.status, 0, `expected refusal for ${invalid}`)
    assert.match(result.stderr, /relay exemption/u, `expected relay refusal message for ${invalid}`)
  }
})

test('Node NO_PROXY host:port matching bypasses only the exact port for fetch and node:http', async t => {
  const proxyRequests = []
  let exemptedHits = 0
  let otherPortHits = 0
  const proxy = createServer((req, res) => {
    proxyRequests.push(req.url)
    res.writeHead(403).end('proxy-denied')
  }).listen(0, '127.0.0.1')
  const exempted = createServer((_req, res) => {
    exemptedHits += 1
    res.end('direct-target')
  }).listen(0, '127.0.0.1')
  const otherPort = createServer((_req, res) => {
    otherPortHits += 1
    res.end('unlisted-target')
  }).listen(0, '127.0.0.1')
  t.after(() => {
    proxy.closeAllConnections()
    proxy.close()
    exempted.closeAllConnections()
    exempted.close()
    otherPort.closeAllConnections()
    otherPort.close()
  })
  await Promise.all([once(proxy, 'listening'), once(exempted, 'listening'), once(otherPort, 'listening')])

  const proxyOrigin = `http://127.0.0.1:${proxy.address().port}`
  const exemptedPort = exempted.address().port
  const otherListenPort = otherPort.address().port

  const child = `
    import assert from 'node:assert/strict'
    import { request as httpRequest } from 'node:http'
    import { configureEgressProxy } from ${JSON.stringify(preloadUrl)}

    const exemptedPort = Number(process.argv[1])
    const otherPort = Number(process.argv[2])
    const httpGet = url => new Promise((resolve, reject) => {
      const req = httpRequest(url, res => {
        let body = ''
        res.setEncoding('utf8')
        res.on('data', chunk => { body += chunk })
        res.on('end', () => resolve({ status: res.statusCode, body }))
      })
      req.once('error', reject)
      req.end()
    })

    // Reapply with a hostname relay exemption alongside the TCP door.
    configureEgressProxy(['connection-reports.invalid:15432'])

    // Exact IPv4 host:port bypasses the proxy for both fetch and node:http.
    const directFetch = await fetch('http://127.0.0.1:' + exemptedPort + '/door-fetch')
    assert.equal(directFetch.status, 200)
    assert.equal(await directFetch.text(), 'direct-target')
    assert.deepEqual(await httpGet('http://127.0.0.1:' + exemptedPort + '/door-http'), { status: 200, body: 'direct-target' })

    // A different port on the same IPv4 host goes through the proxy for both fetch and node:http.
    const proxiedFetch = await fetch('http://127.0.0.1:' + otherPort + '/other-fetch')
    assert.equal(proxiedFetch.status, 403)
    await proxiedFetch.body.cancel()
    assert.deepEqual(await httpGet('http://127.0.0.1:' + otherPort + '/other-http'), { status: 403, body: 'proxy-denied' })

    // Exact DNS host:port bypasses the proxy (never contacts proxy, attempts direct lookup).
    await assert.rejects(() => fetch('http://connection-reports.invalid:15432/relay-fetch'))
    await assert.rejects(() => httpGet('http://connection-reports.invalid:15432/relay-http'))

    // A different port on the same DNS host goes through the proxy for both fetch and node:http.
    const relayOtherFetch = await fetch('http://connection-reports.invalid:8080/relay-other-fetch')
    assert.equal(relayOtherFetch.status, 403)
    await relayOtherFetch.body.cancel()
    assert.deepEqual(await httpGet('http://connection-reports.invalid:8080/relay-other-http'), { status: 403, body: 'proxy-denied' })
  `

  const { stderr } = await execFileAsync(process.execPath, [
    '--import', preload, '--input-type=module', '-e', child, String(exemptedPort), String(otherListenPort),
  ], {
    env: {
      ...process.env,
      no_proxy: `127.0.0.1:${otherListenPort}`,
      NO_PROXY: `127.0.0.1:${otherListenPort}`,
      REGISTRY_FUNCTIONS_EGRESS_PROXY: proxyOrigin,
      REGISTRY_FUNCTIONS_PRODUCTS_URL: `127.0.0.1:${exemptedPort}`,
    },
    encoding: 'utf8',
    timeout: 10_000,
  })
  assert.equal(stderr, '')
  assert.equal(exemptedHits, 2)
  assert.equal(otherPortHits, 0)
  assert.deepEqual(proxyRequests, [
    `http://127.0.0.1:${otherListenPort}/other-fetch`,
    `http://127.0.0.1:${otherListenPort}/other-http`,
    'http://connection-reports.invalid:8080/relay-other-fetch',
    'http://connection-reports.invalid:8080/relay-other-http',
  ])
})

test('startHost exempts mapped connection relays alongside the products door and sends unlisted loopback through the proxy', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'reference-host-egress-'))
  t.after(() => rm(scratch, { recursive: true }))
  const connectionsDir = join(scratch, 'connections')
  const secretsDir = join(scratch, 'secrets')
  const root = join(scratch, 'bundle')
  await mkdir(connectionsDir)
  await mkdir(secretsDir)
  await mkdir(join(root, 'functions'), { recursive: true })
  await mkdir(join(root, 'project/web/dist'), { recursive: true })

  for (const [name, address] of Object.entries({
    ledger: {
      kind: 'postgres', host: 'connection-ledger', port: 15432, database: 'public records/#',
      serverName: connectionLiterals.allowed[0],
    },
    terminal: { kind: 'tcp', host: 'connection-terminal', port: 15432 },
    unused: { kind: 'tcp', host: 'connection-unused', port: 15432 },
  })) {
    await writeFile(join(connectionsDir, name + '.json'), JSON.stringify(address))
  }
  await writeFile(join(secretsDir, 'projected'), JSON.stringify({ user: 'fixture+user', password: 'canary p@ss:%/#?' }), { mode: 0o600 })
  await symlink('projected', join(secretsDir, 'connection-ledger'))

  const manifest = {
    declarationDigest: 'd'.repeat(64),
    serviceId: 'business-registration',
    preview: { page: '/' },
    connections: { ledger: { kind: 'postgres' }, terminal: { kind: 'tcp' }, unused: { kind: 'tcp' } },
    functions: [
      {
        id: 'register-business', entry: 'functions/register-business.mjs', secrets: [],
        connections: [{ name: 'ledger', kind: 'postgres' }],
        timeoutSeconds: 10, bodyBytes: 65_536, concurrency: { perCaller: 4, total: 8 },
      },
      {
        id: 'check-business', entry: 'functions/check-business.mjs', secrets: [],
        connections: [{ name: 'terminal', kind: 'tcp' }],
        timeoutSeconds: 10, bodyBytes: 65_536, concurrency: { perCaller: 4, total: 8 },
      },
    ],
    staticOutput: 'project/web/dist',
  }
  await writeFile(join(root, 'manifest.json'), JSON.stringify(manifest))
  for (const id of ['register-business', 'check-business']) {
    await writeFile(join(root, 'functions', id + '.mjs'), `
      const handle = async (request) => {
        const target = new URL(request.url).searchParams.get('target')
        const response = await fetch(target)
        return Response.json({ status: response.status, body: await response.text(), noProxy: process.env.NO_PROXY })
      }
      export default {
        name: '${id}',
        handle,
        notStarted: () => new Response(null, { status: 503, headers: { 'retry-after': '1' } }),
      }
    `)
  }
  await writeFile(join(root, 'project/web/dist/index.html'), 'index.html')
  const digest = await bundleDigest(root)

  const proxyRequests = []
  let unlistedHits = 0
  let doorHits = 0
  const proxy = createServer((req, res) => {
    proxyRequests.push(req.url)
    res.writeHead(403).end('proxy-denied')
  }).listen(0, '127.0.0.1')
  const unlisted = createServer((_req, res) => {
    unlistedHits += 1
    res.end('unlisted-loopback')
  }).listen(0, '127.0.0.1')
  const door = createServer((_req, res) => {
    doorHits += 1
    res.end('tcp-door')
  }).listen(0, '127.0.0.1')
  t.after(() => {
    proxy.closeAllConnections()
    proxy.close()
    unlisted.closeAllConnections()
    unlisted.close()
    door.closeAllConnections()
    door.close()
  })
  await Promise.all([once(proxy, 'listening'), once(unlisted, 'listening'), once(door, 'listening')])

  const hostUrl = new URL('../host.mjs', import.meta.url).href
  const coordinatorHeader = Buffer.from(JSON.stringify({ kind: 'service', via: 'coordinator', role: null, clientId: 'test-coordinator' })).toString('base64url')
  const proxyOrigin = `http://127.0.0.1:${proxy.address().port}`
  const doorAddr = `127.0.0.1:${door.address().port}`
  const unlistedUrl = `http://127.0.0.1:${unlisted.address().port}/probe`
  const recipeDir = fileURLToPath(new URL('..', import.meta.url))

  const childScript = `
    import assert from 'node:assert/strict'
    import { Agent } from 'undici'
    import { startHost } from ${JSON.stringify(hostUrl)}
    const [bundleDir, expectedDigest, connectionsDir, secretsDir, productsUrl, targetUrl, expectedNoProxy] = process.argv.slice(1)
    const host = await startHost(bundleDir, expectedDigest, {
      functionsPort: 0, pagesPort: 0, publicOrigin: 'https://apply.example.test',
      productsUrl, connectionsDir, secretsDir, report: () => {},
    })
    const direct = new Agent()
    try {
      assert.equal(process.env.NO_PROXY, expectedNoProxy)
      const response = await fetch(host.functionsOrigin + '/api/functions/check-business?target=' + encodeURIComponent(targetUrl), {
        headers: { 'registry-call-caller': ${JSON.stringify(coordinatorHeader)} },
        dispatcher: direct,
      })
      assert.equal(response.status, 200)
      console.log(await response.text())
    } finally {
      await direct.close()
      await host.close()
    }
  `

  function assertChildOutput({ stdout, stderr }, expected) {
    assert.equal(stderr, '')
    const [notice, response, ...trailing] = stdout.split('\n')
    assert.equal(notice, 'Connection ledger: no migrations declared.')
    assert.deepEqual(JSON.parse(response), expected)
    assert.deepEqual(trailing, [''])
  }

  // 1. TCP door + mapped connections: unlisted loopback gets 403 via proxy, door works directly.
  const tcpExpectedNoProxy = `${doorAddr},connection-ledger:15432,connection-terminal:15432,connection-unused:15432`
  const tcpResult = await execFileAsync(process.execPath, [
    '--import', preload, '--input-type=module', '-e', childScript,
    root, digest, connectionsDir, secretsDir, doorAddr, unlistedUrl, tcpExpectedNoProxy,
  ], {
    cwd: recipeDir,
    env: {
      ...process.env,
      no_proxy: `127.0.0.1:${unlisted.address().port}`,
      NO_PROXY: `127.0.0.1:${unlisted.address().port}`,
      REGISTRY_FUNCTIONS_EGRESS_PROXY: proxyOrigin,
      REGISTRY_FUNCTIONS_PRODUCTS_URL: doorAddr,
    },
    encoding: 'utf8',
    timeout: 10_000,
  })
  assertChildOutput(tcpResult, {
    status: 403, body: 'proxy-denied', noProxy: tcpExpectedNoProxy,
  })
  assert.equal(unlistedHits, 0)
  assert.deepEqual(proxyRequests, [unlistedUrl])

  // 2. TCP door itself bypasses the proxy when called from a function.
  const doorCall = await execFileAsync(process.execPath, [
    '--import', preload, '--input-type=module', '-e', childScript,
    root, digest, connectionsDir, secretsDir, doorAddr, `http://${doorAddr}/ok`, tcpExpectedNoProxy,
  ], {
    cwd: recipeDir,
    env: {
      ...process.env,
      REGISTRY_FUNCTIONS_EGRESS_PROXY: proxyOrigin,
      REGISTRY_FUNCTIONS_PRODUCTS_URL: doorAddr,
    },
    encoding: 'utf8',
    timeout: 10_000,
  })
  assertChildOutput(doorCall, {
    status: 200, body: 'tcp-door', noProxy: tcpExpectedNoProxy,
  })
  assert.equal(doorHits, 1)

  // 3. Unix-socket door + mapped connections: NO_PROXY has only relays (no leading comma).
  const unixExpectedNoProxy = 'connection-ledger:15432,connection-terminal:15432,connection-unused:15432'
  const unixResult = await execFileAsync(process.execPath, [
    '--import', preload, '--input-type=module', '-e', childScript,
    root, digest, connectionsDir, secretsDir, 'unix:/run/door.sock', unlistedUrl, unixExpectedNoProxy,
  ], {
    cwd: recipeDir,
    env: {
      ...process.env,
      REGISTRY_FUNCTIONS_EGRESS_PROXY: proxyOrigin,
      REGISTRY_FUNCTIONS_PRODUCTS_URL: 'unix:/run/door.sock',
    },
    encoding: 'utf8',
    timeout: 10_000,
  })
  assertChildOutput(unixResult, {
    status: 403, body: 'proxy-denied', noProxy: unixExpectedNoProxy,
  })
  assert.equal(unlistedHits, 0)
})
