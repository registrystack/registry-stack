import assert from 'node:assert/strict'
import { execFile, execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import dns from 'node:dns'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { chmod, copyFile, mkdtemp, mkdir, readFile, realpath, writeFile, rm, symlink } from 'node:fs/promises'
import { createRequire, registerHooks } from 'node:module'
import { connect as netConnect, createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { request as httpRequest } from 'node:http'
import { basename, dirname, isAbsolute, join } from 'node:path'
import { TLSSocket } from 'node:tls'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { brotliCompressSync, deflateRawSync, deflateSync, gzipSync, zstdCompressSync } from 'node:zlib'
import connectionLiterals from './connection-literals.json' with { type: 'json' }
import { bundleDigest, startHost } from '../host.mjs'
import { MigrationError } from '../migrations.mjs'
import { storeCollection } from '../../../../clients/typescript/functions/store.ts'
import { assertRawBytesEqual, deterministicBytes, rawHttpRequest } from './raw-http.mjs'

const route = '/api/functions/register-business'
const coordinatorHeader = Buffer.from(JSON.stringify({ kind: 'service', via: 'coordinator', role: null, clientId: 'test-coordinator' })).toString('base64url')
const submission = { legalName: 'Harbour Bicycle Cooperative', registrationNumber: 'BR-2026-001' }
const publicOrigin = 'https://apply.example.test'
// The gateway's internal door for functions, as an address.
const productsUrl = '127.0.0.1:8130'
// The options every host needs before it reads its bundle.
const required = { publicOrigin, productsUrl }

// A stand-in for the FunctionModule that defineFunction(name, handler) builds around a handler.
// The prelude holds the module's imports and its own state.
const functionModule = (handler, prelude = '') => name => `
  ${prelude}
  const handle = ${handler}
  export default {
    name: '${name}',
    handle,
    notStarted: () => new Response(null, { status: 503, headers: { 'retry-after': '1' } }),
  }
`

// A stand-in for a compiled defineFunction binding: it records the host values it was handed
// and each call it serves, with the caller kind Session sets. The body "fail"
// throws an error whose text holds request values.
const bindingModule = functionModule(`async (request, host) => {
    globalThis.referenceHosts?.push(host)
    const body = await request.text()
    const caller = request.headers.get('registry-call-caller')
    globalThis.referenceCalls?.push({
      via: caller ? JSON.parse(Buffer.from(caller, 'base64url')).via : null,
      url: request.url, authorization: request.headers.get('authorization'), body,
    })
    if (body === 'fail') throw new Error('synthetic failure: ' + body + ' ' + request.headers.get('authorization'))
    return Response.json({ received: JSON.parse(body) })
  }`)

// The manifest rstack dev export-preview writes: one item per function, with its entry,
// secrets and limits, and the declaration digest and service id.
const manifestFor = (ids, page = '/') => ({
  declarationDigest: 'd'.repeat(64),
  serviceId: 'business-registration',
  preview: { page },
  functions: ids.map(id => ({
    id, entry: `functions/${id}.mjs`, secrets: [], timeoutSeconds: 10, bodyBytes: 65_536,
    concurrency: { perCaller: 4, total: 8 },
  })),
  staticOutput: 'project/web/dist',
})

const businessPages = ['index.html', 'app.js', 'service.css']

async function fixture(t, { module = bindingModule, manifest = manifestFor(['register-business']), pages = businessPages } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'reference-host-test-'))
  t.after(() => rm(root, { recursive: true }))
  await mkdir(join(root, 'functions'))
  await mkdir(join(root, 'project/web/dist'), { recursive: true })
  await writeFile(join(root, 'manifest.json'), typeof manifest === 'string' ? manifest : JSON.stringify(manifest))
  const named = typeof manifest === 'string' ? (() => {
    try { return JSON.parse(manifest)?.functions } catch { return undefined }
  })() : manifest?.functions
  for (const item of Array.isArray(named) ? named : []) {
    const id = item?.id
    if (typeof id === 'string' && /^[a-z][a-z0-9_-]*$/u.test(id)) {
      await writeFile(join(root, 'functions', id + '.mjs'), typeof module === 'function' ? module(id) : module)
    }
  }
  for (const name of pages) {
    await mkdir(join(root, 'project/web/dist', name, '..'), { recursive: true })
    await writeFile(join(root, 'project/web/dist', name), name)
  }
  return root
}

async function start(t, root, options = {}) {
  const outcomes = []
  globalThis.referenceHosts = []
  globalThis.referenceCalls = []
  const host = await startHost(root, await bundleDigest(root), {
    functionsPort: 0, pagesPort: 0, ...required, report: outcome => outcomes.push(outcome), ...options,
  })
  t.after(host.close)
  return { host, outcomes }
}

function post(origin, { path = route, body = submission, authorization = 'Bearer synthetic.caller.token', platform = {} } = {}) {
  const headers = { 'content-type': 'application/json', ...platform }
  if (authorization) headers.authorization = authorization
  return fetch(origin + path, {
    method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body), redirect: 'manual',
  })
}

// One request over plain node:http so neither request Accept-Encoding nor response
// Content-Encoding is altered or decoded by fetch.
const rawRequest = (origin, { method = 'POST', path = route, headers = {}, body } = {}) => rawHttpRequest(origin + path, {
  method,
  headers,
  body: body === undefined || Buffer.isBuffer(body) || typeof body === 'string' ? body : JSON.stringify(body),
})

// The host's own answer to a call it could not complete: a problem, never the function's text.
async function assertProblem(response, status, code, message) {
  assert.equal(response.status, status, message)
  assert.equal(response.headers.get('content-type'), 'application/problem+json', message)
  assert.equal((await response.json()).code, code, message)
}

test('the host CLI rejects either legacy bundle variable even with the current names set', async t => {
  const bundle = await fixture(t)
  const cli = fileURLToPath(new URL('../host.mjs', import.meta.url))
  const env = {
    TMPDIR: tmpdir(),
    REGISTRY_FUNCTIONS_BUNDLE: bundle,
    REGISTRY_FUNCTIONS_BUNDLE_SHA256: 'invalid',
    REGISTRY_FUNCTIONS_PUBLIC_ORIGIN: publicOrigin,
    REGISTRY_FUNCTIONS_PRODUCTS_URL: productsUrl,
  }
  const run = values => spawnSync(process.execPath, [cli], {
    env: { ...env, ...values }, encoding: 'utf8', timeout: 60_000,
  })
  for (const legacy of ['BUSINESS_BUNDLE', 'BUSINESS_BUNDLE_SHA256']) {
    for (const value of ['legacy-value', '']) {
      const result = run({ [legacy]: value })
      assert.equal(result.status, 1, result.error)
      assert.match(result.stderr, new RegExp(legacy + '.*REGISTRY_FUNCTIONS_' + legacy.slice('BUSINESS_'.length), 'u'))
      assert.doesNotMatch(result.stderr, /legacy-value/u)
    }
  }
  const currentNames = run({})
  assert.equal(currentNames.status, 1, currentNames.error)
  assert.match(currentNames.stderr, /digest differs from the deployment pin/u)
})

test('a deployment pin binds the exact manifest, service declaration and handlers before import', async t => {
  const root = await fixture(t, { module: functionModule('() => new Response()', 'throw new Error("imported")') })
  const digest = await bundleDigest(root)
  const pins = {
    declarationSha256: 'd'.repeat(64),
    manifestSha256: createHash('sha256').update(await readFile(join(root, 'manifest.json'))).digest('hex'),
    functionsListen: 'unix:' + root + '.sock', pagesPort: 0, ...required,
  }
  for (const [change, refusal] of [
    [{ declarationSha256: '' }, /declaration.*pin/u],
    [{ declarationSha256: 'c'.repeat(64) }, /declaration.*pin/u],
    [{ manifestSha256: undefined }, /manifest.*pin/u],
    [{ manifestSha256: 'c'.repeat(64) }, /manifest.*pin/u],
    [{ functionsListen: undefined }, /private function listener/u],
    [{ functionsListen: '0.0.0.0:8300' }, /private function listener/u],
    [{ functionsListen: '127.0.0.1:8300' }, /Cannot initialize function/u],
  ]) {
    await assert.rejects(startHost(root, digest, { ...pins, ...change }), refusal)
  }
  await writeFile(join(root, 'functions/register-business.mjs'), 'throw new Error("replaced")')
  await assert.rejects(startHost(root, digest, pins), /bundle digest differs/u)
  const empty = await fixture(t, { manifest: manifestFor([]) })
  await assert.rejects(start(t, empty, {
    ...pins, manifestSha256: createHash('sha256').update(await readFile(join(empty, 'manifest.json'))).digest('hex'),
  }), /at least one function/u)
})

test('a pinned host reserves its private listener throughout startup and releases it on failure', async t => {
  for (const address of ['unix', 'tcp']) {
    const gate = Promise.withResolvers()
    const entered = Promise.withResolvers()
    let imports = 0
    globalThis.referenceStartup = () => {
      if (++imports !== 1) throw new Error('second owner imported code')
      entered.resolve()
      return gate.promise
    }
    t.after(() => { delete globalThis.referenceStartup })
    const root = await fixture(t, {
      module: functionModule('() => new Response()', 'await globalThis.referenceStartup()'),
    })
    const digest = await bundleDigest(root)
    const socketPath = root + '.sock'
    const options = {
      ...required, pagesPort: 0, declarationSha256: 'd'.repeat(64),
      manifestSha256: createHash('sha256').update(await readFile(join(root, 'manifest.json'))).digest('hex'),
      functionsListen: address === 'unix' ? 'unix:' + socketPath : '127.0.0.1:8300',
    }
    const starting = startHost(root, digest, options)
    try {
      await Promise.race([entered.promise, starting])
      await assert.rejects(startHost(root, digest, options), /already serving/u)
      assert.equal(imports, 1)
      const status = await new Promise((resolve, reject) => {
        const target = address === 'unix' ? { socketPath } : { host: '127.0.0.1', port: 8300 }
        const call = httpRequest({ ...target, path: route, signal: AbortSignal.timeout(2000) }, reply => {
          reply.resume()
          resolve(reply.statusCode)
        })
        call.once('error', reject)
        call.end()
      })
      assert.equal(status, 503)
    } finally {
      gate.reject(new Error('initialization failed'))
      await assert.rejects(starting, /Cannot initialize function/u)
    }
    globalThis.referenceStartup = () => {}
    const reopened = await startHost(root, digest, options)
    await reopened.close()
  }
})

test('a pinned listener declines admitted calls during startup without dispatching or disclosing inputs', async t => {
  const gate = Promise.withResolvers()
  const entered = Promise.withResolvers()
  let calls = 0
  globalThis.referenceStartup = () => { entered.resolve(); return gate.promise }
  globalThis.referenceDispatch = () => { calls++; return new Response('ready') }
  t.after(() => { delete globalThis.referenceStartup; delete globalThis.referenceDispatch })
  const root = await fixture(t, {
    module: functionModule('() => globalThis.referenceDispatch()', 'await globalThis.referenceStartup()'),
  })
  const lines = []
  t.mock.method(console, 'log', line => lines.push(line))
  t.mock.method(console, 'error', line => lines.push(line))
  const starting = startHost(root, await bundleDigest(root), {
    ...required, pagesPort: 0, declarationSha256: 'd'.repeat(64),
    manifestSha256: createHash('sha256').update(await readFile(join(root, 'manifest.json'))).digest('hex'),
    functionsListen: '127.0.0.1:8300',
  })
  t.after(async () => { gate.resolve(); await (await starting).close() })
  await Promise.race([entered.promise, starting])
  const origin = 'http://127.0.0.1:8300'
  const platform = { ...callHeaders, 'registry-call-caller': coordinatorHeader }
  const answer = await post(origin, { platform })
  assert.equal(answer.status, 503)
  assert.equal(answer.headers.get('retry-after'), '1')
  assert.equal(answer.headers.get('connection'), 'close')
  assert.equal(answer.headers.get('cache-control'), 'no-store')
  assert.equal(answer.headers.get('registry-function-outcome'), null)
  assert.equal(answer.headers.get('registry-call-id'), sentCallId)
  assert.equal(answer.headers.get('content-type'), 'application/problem+json')
  assert.deepEqual(await answer.json(), {
    type: 'https://id.registrystack.org/problems/registry-platform/function/not-started',
    title: 'Function not started', status: 503, code: 'function.not-started',
    detail: 'The function host did not start this call.', traceId: sentCallId, outcomeUnknown: false,
  })
  const invalid = await post(origin, { platform: { ...platform, 'registry-call-id': 'private-canary' } })
  assert.equal(invalid.headers.has('registry-call-id'), false)
  assert.equal((await invalid.json()).traceId, undefined)
  const publicCaller = Buffer.from(JSON.stringify({ kind: 'public', via: 'public' })).toString('base64url')
  const open = await post(origin, { platform: { ...platform, 'registry-call-caller': publicCaller } })
  assert.equal(open.headers.has('registry-call-id'), false)
  assert.equal((await open.json()).traceId, undefined)
  for (const options of [{ authorization: null }, { path: '/api/functions/unknown', platform }]) {
    const refused = await post(origin, options)
    assert.equal(refused.status, 503)
    assert.equal(await refused.text(), '')
  }
  assert.equal(calls, 0)
  const outcome = { function: 'register-business', caller: 'coordinator', status: 503 }
  assert.deepEqual(lines.map(line => JSON.parse(line)), [outcome, outcome])
  gate.resolve()
  await starting
  assert.equal(await (await post(origin, { platform })).text(), 'ready')
  assert.equal(calls, 1)
})

test('the CLI refuses a stale deployment before importing code and omits the supplied value', async t => {
  const root = await fixture(t, { module: functionModule('() => new Response()', 'throw new Error("imported")') })
  const result = spawnSync(process.execPath, [fileURLToPath(new URL('../host.mjs', import.meta.url))], {
    encoding: 'utf8', timeout: 60_000, env: {
      REGISTRY_FUNCTIONS_BUNDLE: root, REGISTRY_FUNCTIONS_BUNDLE_SHA256: await bundleDigest(root),
      REGISTRY_FUNCTIONS_MANIFEST_SHA256: createHash('sha256').update(await readFile(join(root, 'manifest.json'))).digest('hex'),
      REGISTRY_FUNCTIONS_DECLARATION_SHA256: 'private-canary',
      REGISTRY_FUNCTIONS_PUBLIC_ORIGIN: publicOrigin, REGISTRY_FUNCTIONS_PRODUCTS_URL: productsUrl,
      REGISTRY_FUNCTIONS_LISTEN: 'unix:' + root + '.sock',
    },
  })
  assert.equal(result.status, 1)
  assert.equal(result.stdout, '')
  assert.match(result.stderr, /declaration.*pin/u)
  assert.doesNotMatch(result.stderr, /private-canary|imported/u)
})

test('a checked page-only bundle starts without a function listener or products door', async t => {
  const root = await fixture(t, { manifest: manifestFor([]) })
  const { host } = await start(t, root, { productsUrl: undefined })
  assert.equal(host.functionsOrigin, undefined)
  const response = await fetch(host.pagesOrigin)
  assert.equal(response.status, 200)
  assert.equal(await response.text(), 'index.html')
})

test('the configured function listener can serve the public path on a Unix socket', async t => {
  const root = await fixture(t)
  const listenerPath = root + '.sock'
  t.after(() => rm(listenerPath, { force: true }))
  await start(t, root, { functionsListen: 'unix:' + listenerPath })
  const { status, body } = await new Promise((resolve, reject) => {
    const request = httpRequest({ socketPath: listenerPath, path: route, method: 'POST' }, async response => {
      try {
        const chunks = []
        for await (const chunk of response) chunks.push(chunk)
        resolve({ status: response.statusCode, body: JSON.parse(Buffer.concat(chunks)) })
      } catch (error) {
        reject(error)
      }
    })
    request.once('error', reject)
    request.end(JSON.stringify(submission))
  })
  assert.equal(status, 200)
  assert.deepEqual(body, { received: submission })
})

test('the host builds each function from its default export and serves it to a page', async t => {
  const { host, outcomes } = await start(t, await fixture(t))
  const response = await post(host.functionsOrigin)
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { received: submission })
  // The host values a function gets with each call: the functions door and its own secrets,
  // frozen, with no credential.
  assert.equal(globalThis.referenceHosts.length, 1)
  const [given] = globalThis.referenceHosts
  assert.ok(Object.isFrozen(given))
  assert.equal(given.productsUrl, productsUrl)
  assert.deepEqual(given.secrets, {})
  // The binding receives the call at its public URL, with the bearer it came with.
  assert.deepEqual(globalThis.referenceCalls, [{
    via: null, url: publicOrigin + route, authorization: 'Bearer synthetic.caller.token', body: JSON.stringify(submission),
  }])
  assert.deepEqual(outcomes, [{ function: 'register-business', caller: 'page', status: 200 }])
})

function connectionManifest() {
  const manifest = manifestFor(['register-business', 'check-business'])
  manifest.connections = { ledger: { kind: 'postgres' }, terminal: { kind: 'tcp' }, unused: { kind: 'tcp' } }
  manifest.functions[0].connections = [{ name: 'ledger', kind: 'postgres' }]
  manifest.functions[1].connections = [{ name: 'terminal', kind: 'tcp' }]
  return manifest
}

const upstreamDnsHost = new URL(publicOrigin).hostname
const allowedIpv4 = connectionLiterals.allowed.find(host => !host.includes(':'))
const allowedIpv6 = connectionLiterals.allowed.find(host => host.includes(':'))
const syntheticCaPem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'

async function mountedConnections(t, user = 'fixture+user', { serverName = upstreamDnsHost, caBundle } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'reference-connections-'))
  t.after(() => rm(directory, { recursive: true }))
  const connectionsDir = join(directory, 'connections')
  const secretsDir = join(directory, 'secrets')
  await mkdir(connectionsDir)
  await mkdir(secretsDir)
  const caBundleFile = join(secretsDir, 'connection-ledger-ca.pem')
  const ledger = {
    kind: 'postgres', host: 'connection-ledger', port: 15432, database: 'public records/#', serverName,
    ...(caBundle !== undefined && { caBundleFile }),
  }
  for (const [name, address] of Object.entries({
    ledger,
    terminal: { kind: 'tcp', host: 'connection-terminal', port: 15432 },
    unused: { kind: 'tcp', host: 'connection-unused', port: 15432 },
  })) {
    await writeFile(join(connectionsDir, name + '.json'), JSON.stringify(address))
  }
  const credentials = { user, password: 'canary p@ss:%/#?' }
  await writeFile(join(secretsDir, 'projected'), JSON.stringify(credentials), { mode: 0o600 })
  await symlink('projected', join(secretsDir, 'connection-ledger'))
  if (caBundle !== undefined) {
    await writeFile(join(secretsDir, 'projected-ca.pem'), caBundle, { mode: 0o644 })
    await symlink('projected-ca.pem', caBundleFile)
  }
  return { connectionsDir, secretsDir, credentials, caBundleFile }
}

test('the host exposes only declared function connections as frozen data-only objects', async t => {
  const { connectionsDir, secretsDir, credentials } = await mountedConnections(t)
  const manifest = connectionManifest()
  manifest.functions.push({
    id: 'unlisted', entry: 'functions/unlisted.mjs', secrets: [], connections: [], timeoutSeconds: 10, bodyBytes: 65_536,
    concurrency: { perCaller: 4, total: 8 },
  })
  const root = await fixture(t, { manifest })
  const manifestSha256 = createHash('sha256').update(await readFile(join(root, 'manifest.json'))).digest('hex')
  const { host } = await start(t, root, { connectionsDir, secretsDir, manifestSha256 })
  for (const name of ['register-business', 'check-business', 'unlisted']) {
    const response = await post(host.functionsOrigin, { path: '/api/functions/' + name })
    await response.arrayBuffer()
    assert.equal(response.status, 200)
  }
  const [first, second, third] = globalThis.referenceHosts
  const { ledger } = first.connections
  assert.deepEqual(Object.keys(first.connections), ['ledger'])
  assert.deepEqual(Object.keys(ledger).sort(), ['database', 'host', 'kind', 'password', 'port', 'tls', 'user'])
  assert.equal(ledger.kind, 'postgres')
  assert.equal(ledger.host, 'connection-ledger')
  assert.equal(ledger.port, 15432)
  assert.equal(ledger.database, 'public records/#')
  assert.equal(ledger.user, credentials.user)
  assert.ok(ledger.password === credentials.password, 'postgres host connection password must match mounted credential')
  assert.equal(typeof ledger.tls, 'object')
  assert.ok(ledger.tls !== null)
  assert.deepEqual(Object.keys(ledger.tls), ['serverName'])
  assert.equal(ledger.tls.serverName, upstreamDnsHost)
  assert.equal('ca' in ledger.tls, false)
  assert.equal('caBundleFile' in ledger.tls, false)
  assert.equal('url' in ledger, false)
  assert.equal('caBundleFile' in ledger, false)
  assert.equal('migrations' in ledger, false)
  assert.deepEqual(second.connections, { terminal: { kind: 'tcp', host: 'connection-terminal', port: 15432 } })
  assert.deepEqual(Object.keys(second.connections.terminal), ['kind', 'host', 'port'])
  assert.deepEqual(third.connections, {})
  assert.ok(Object.isFrozen(first.connections) && Object.isFrozen(ledger) && Object.isFrozen(ledger.tls)
    && Object.isFrozen(second.connections) && Object.isFrozen(second.connections.terminal)
    && Object.isFrozen(third.connections))
  assert.deepEqual(first.secrets, {})
  assert.deepEqual(second.secrets, {})
  assert.deepEqual(third.secrets, {})
})

test('the host exposes postgres serverName (DNS, IPv4, IPv6) and optional public CA in frozen tls metadata without paths or migration metadata', async t => {
  const root = await fixture(t, { manifest: connectionManifest() })
  for (const [label, serverName, caBundle] of [
    ['dns without ca', upstreamDnsHost, undefined],
    ['ipv4 without ca', allowedIpv4, undefined],
    ['ipv6 without ca', allowedIpv6, undefined],
    ['dns with public ca', upstreamDnsHost, syntheticCaPem],
    ['ipv4 with public ca', allowedIpv4, syntheticCaPem],
    ['ipv6 with public ca', allowedIpv6, syntheticCaPem],
  ]) {
    const { connectionsDir, secretsDir, credentials } = await mountedConnections(t, 'fixture+user', { serverName, caBundle })
    const { host } = await start(t, root, { connectionsDir, secretsDir })
    try {
      const response = await post(host.functionsOrigin, { path: '/api/functions/register-business' })
      await response.arrayBuffer()
      assert.equal(response.status, 200, label)
      const [given] = globalThis.referenceHosts
      const { ledger } = given.connections
      assert.deepEqual(Object.keys(given.connections), ['ledger'], label)
      assert.deepEqual(Object.keys(ledger).sort(), ['database', 'host', 'kind', 'password', 'port', 'tls', 'user'], label)
      assert.equal(ledger.kind, 'postgres', label)
      assert.equal(ledger.host, 'connection-ledger', label)
      assert.equal(ledger.port, 15432, label)
      assert.equal(ledger.database, 'public records/#', label)
      assert.equal(ledger.user, credentials.user, label)
      assert.ok(ledger.password === credentials.password, `${label}: postgres password must match mounted credential`)
      assert.equal(typeof ledger.tls, 'object', label)
      assert.ok(ledger.tls !== null, label)
      assert.ok(Object.isFrozen(given.connections) && Object.isFrozen(ledger) && Object.isFrozen(ledger.tls), label)
      assert.equal(ledger.tls.serverName, serverName, label)
      if (caBundle === undefined) {
        assert.deepEqual(Object.keys(ledger.tls), ['serverName'], label)
        assert.equal('ca' in ledger.tls, false, label)
      } else {
        assert.deepEqual(Object.keys(ledger.tls).sort(), ['ca', 'serverName'], label)
        assert.equal(ledger.tls.ca, caBundle, label)
      }
      assert.equal('url' in ledger, false, label)
      assert.equal('serverName' in ledger, false, label)
      assert.equal('ca' in ledger, false, label)
      assert.equal('caBundleFile' in ledger, false, label)
      assert.equal('caBundleFile' in ledger.tls, false, label)
      assert.equal('migrations' in ledger, false, label)
      assert.equal('migrations' in ledger.tls, false, label)
      assert.deepEqual(given.secrets, {}, label)
    } finally {
      await host.close()
    }
  }
})

test('the host refuses invalid manifest connection declarations and references', async t => {
  for (const edit of [
    manifest => { manifest.connections = [] },
    manifest => { manifest.connections['../ledger'] = { kind: 'tcp' } },
    manifest => { manifest.connections.ledger.database = 'inline' },
    manifest => { manifest.functions[0].connections[0].name = 'unknown' },
    manifest => { manifest.functions[0].connections[0].kind = 'tcp' },
    manifest => { manifest.functions[0].connections.push(manifest.functions[0].connections[0]) },
  ]) {
    const manifest = connectionManifest()
    edit(manifest)
    await assert.rejects(bundleDigest(await fixture(t, { manifest })), /Use a preview bundle/)
  }
})

test('the host checks the exact manifest and every mounted declaration before listening', async t => {
  const root = await fixture(t, { manifest: connectionManifest() })
  const { connectionsDir, secretsDir } = await mountedConnections(t)
  const options = { ...required, functionsPort: 0, pagesPort: 0, connectionsDir, secretsDir }
  await assert.rejects(start(t, root, { ...options, manifestSha256: 'a'.repeat(64) }), /manifest.*deployment pin/)
  await rm(join(connectionsDir, 'unused.json'))
  await assert.rejects(start(t, root, options), /Connection unused.*mapping file/)
  await writeFile(join(connectionsDir, 'unused.json'), '{"kind":"postgres","host":"relay","port":15432}')
  await assert.rejects(start(t, root, options), /Connection unused.*mapping file/)
  for (const blockedHost of ['127.0.0.1', 'localhost', 'sub.localhost', '0.0.0.0', '169.254.169.254', '168.63.129.16', '100.100.100.200', 'metadata.google.internal', '[::1]', '2130706433', '0x7f000001', '0x7f.0x1', '127.0.0.0x1', '169.254.169.0xfe', '127.0.0.0x', '0x']) {
    await writeFile(join(connectionsDir, 'unused.json'), JSON.stringify({ kind: 'tcp', host: blockedHost, port: 15432 }))
    await assert.rejects(start(t, root, options), /Connection unused.*mapping file/, blockedHost)
  }
  await writeFile(join(connectionsDir, 'unused.json'), '{"kind":"tcp","host":"relay","port":15432}')
  await chmod(join(secretsDir, 'projected'), 0o644)
  await assert.rejects(start(t, root, options), /Connection ledger.*credential file/)
  await chmod(join(secretsDir, 'projected'), 0o600)
  await writeFile(join(secretsDir, 'projected'), '{"password":"private-canary","user":7}')
  await assert.rejects(start(t, root, options), error => {
    assert.match(error.message, /Connection ledger.*credential file/)
    assert.doesNotMatch(error.message, /private-canary/)
    return true
  })
})

test('the host validates postgres serverName, per-connection CA mount and refuses verification switches before listening', async t => {
  const root = await fixture(t, { manifest: connectionManifest() })
  const { connectionsDir, secretsDir, caBundleFile } = await mountedConnections(t)
  const options = { ...required, functionsPort: 0, pagesPort: 0, connectionsDir, secretsDir }
  const ledgerPath = join(connectionsDir, 'ledger.json')
  const unusedPath = join(connectionsDir, 'unused.json')
  const validLedger = JSON.parse(await readFile(ledgerPath, 'utf8'))
  const validUnused = JSON.parse(await readFile(unusedPath, 'utf8'))

  const assertMappingRefused = async (connection, ...canaries) => {
    await assert.rejects(start(t, root, options), error => {
      assert.equal(error.message, `Connection ${connection} is missing a valid mapping file.`)
      for (const canary of canaries) {
        if (canary) assert.equal(error.message.includes(canary), false)
      }
      return true
    })
  }

  // Missing serverName on postgres is refused.
  const withoutServerName = { ...validLedger }
  delete withoutServerName.serverName
  await writeFile(ledgerPath, JSON.stringify(withoutServerName))
  await assertMappingRefused('ledger')

  // Malformed and refused upstream serverName values are refused value-free.
  for (const badServerName of [
    '', null, 42, 'canary value', upstreamDnsHost.toUpperCase(), `${upstreamDnsHost}:5432`,
    `[${allowedIpv6}]`, `${allowedIpv6}%0`, `${upstreamDnsHost}/path`, ...connectionLiterals.refused,
  ]) {
    await writeFile(ledgerPath, JSON.stringify({ ...validLedger, serverName: badServerName }))
    await assertMappingRefused('ledger', typeof badServerName === 'string' && badServerName ? badServerName : undefined)
  }

  // Extra fields, including any TLS verification switch, are refused on postgres (with or without CA) and tcp.
  for (const [key, value] of [
    ['insecure', true], ['skipTlsVerify', true], ['tlsVerify', false], ['rejectUnauthorized', false],
    ['sslmode', 'disable'], ['extraCanaryKey', 'extraCanaryValue'],
  ]) {
    const valueCanary = typeof value === 'string' ? value : undefined
    await writeFile(ledgerPath, JSON.stringify({ ...validLedger, [key]: value }))
    await assertMappingRefused('ledger', key, valueCanary)
    await writeFile(ledgerPath, JSON.stringify({ ...validLedger, caBundleFile, [key]: value }))
    await assertMappingRefused('ledger', key, valueCanary)
    await writeFile(ledgerPath, JSON.stringify(validLedger))
    await writeFile(unusedPath, JSON.stringify({ ...validUnused, [key]: value }))
    await assertMappingRefused('unused', key, valueCanary)
    await writeFile(unusedPath, JSON.stringify(validUnused))
  }

  // TCP preserves exact 3-field shape and refuses postgres-only keys.
  for (const extra of [
    { serverName: upstreamDnsHost },
    { caBundleFile: join(secretsDir, 'connection-unused-ca.pem') },
    { database: 'unused' },
  ]) {
    await writeFile(unusedPath, JSON.stringify({ ...validUnused, ...extra }))
    await assertMappingRefused('unused')
  }
  await writeFile(unusedPath, JSON.stringify(validUnused))

  // caBundleFile must match the exact expected per-connection CA mount and never select an arbitrary file.
  const arbitraryCa = join(secretsDir, 'other-ca.pem')
  await writeFile(arbitraryCa, syntheticCaPem, { mode: 0o644 })
  for (const badPath of [
    arbitraryCa,
    join(secretsDir, 'connection-other-ca.pem'),
    join(secretsDir, 'connection-ledger'),
    `${secretsDir}/./connection-ledger-ca.pem`,
    `${secretsDir}/sub/../connection-ledger-ca.pem`,
    'connection-ledger-ca.pem',
    '', null, 123,
  ]) {
    await writeFile(ledgerPath, JSON.stringify({ ...validLedger, caBundleFile: badPath }))
    await assertMappingRefused('ledger', typeof badPath === 'string' && badPath ? badPath : undefined)
  }

  // Missing, unreadable, non-regular, empty, non-PEM and private-key CA files fail with the Q4 error.
  await writeFile(ledgerPath, JSON.stringify({ ...validLedger, caBundleFile }))
  const assertCaRefused = async canary => {
    await assert.rejects(start(t, root, options), error => {
      assert.equal(error.message, 'Connection ledger is missing a valid CA bundle file.')
      assert.equal(error.message.includes(secretsDir), false)
      if (canary) assert.equal(error.message.includes(canary), false)
      return true
    })
  }
  await assertCaRefused()

  await writeFile(caBundleFile, syntheticCaPem, { mode: 0o000 })
  t.after(() => chmod(caBundleFile, 0o600).catch(() => {}))
  if (process.geteuid?.() !== 0) {
    await assertCaRefused()
  }
  await chmod(caBundleFile, 0o600)
  await rm(caBundleFile)

  await mkdir(caBundleFile)
  await assertCaRefused()
  await rm(caBundleFile, { recursive: true })

  function pemBlock(label, body) {
    return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`
  }

  for (const [content, canary] of [
    ['', undefined],
    ['canary-non-pem-ca-bytes\n', 'canary-non-pem-ca-bytes'],
    [pemBlock('PRIVATE KEY', 'MIIB'), 'PRIVATE KEY'],
    [syntheticCaPem + pemBlock('EC PRIVATE KEY', 'MIIB'), 'PRIVATE KEY'],
    ['-----BEGIN CERTIFICATE-----\nMIIB\n', undefined],
    [syntheticCaPem.repeat(Math.ceil((256 * 1024) / syntheticCaPem.length) + 1), undefined],
  ]) {
    await writeFile(caBundleFile, content, { mode: 0o644 })
    await assertCaRefused(canary)
  }
})

test('the host reserves every secret name beginning with connection-', async t => {
  for (const name of ['connection-ledger', 'connection-', 'connection-1foo', 'connection-' + 'a'.repeat(31)]) {
    for (const manifest of [connectionManifest(), manifestFor(['register-business'])]) {
      manifest.functions[0].secrets.push(name)
      await assert.rejects(bundleDigest(await fixture(t, { manifest })), /Use a preview bundle/, name)
    }
  }
})

for (const user of ['app', 'id']) {
  test(`the host scrubs connection values and keeps log fields for PostgreSQL user ${user}`, async t => {
    const mounted = await mountedConnections(t, user)
    const message = 'application identity is ready'
    const callId = 'a'.repeat(32)
    const lines = []
    t.mock.method(console, 'error', line => lines.push(JSON.parse(line)))
    const module = functionModule(`(_request, call) => {
      const { host, port, database, user, password } = call.connections.ledger
      if (typeof host !== 'string' || typeof port !== 'number' || typeof database !== 'string'
        || typeof user !== 'string' || typeof password !== 'string') {
        throw new TypeError('missing postgres connection fields')
      }
      const encodedPassword = encodeURIComponent(password)
      const doubleEncodedPassword = encodeURIComponent(encodedPassword)
      const authorUrl = \`postgresql://\${encodeURIComponent(user)}:\${encodedPassword}@\${host}:\${port}/\${encodeURIComponent(database)}\`
      const detail = ['${message}', authorUrl, password, encodedPassword, doubleEncodedPassword].join(' ')
      call.log({ level: 'info', callId: '${callId}', message: '${message}' })
      call.log({ level: 'error', callId: '${callId}', message: detail, fields: { [encodedPassword]: detail } })
      return Response.json({ code: 'function.failed', detail, stack: detail }, {
        status: 500, headers: { 'content-type': 'application/problem+json' },
      })
    }`)
    const root = await fixture(t, { module, manifest: connectionManifest() })
    const { host } = await start(t, root, mounted)
    const response = await post(host.functionsOrigin)
    const problem = await response.json()
    assert.equal(response.status, 500)
    const expected = message + ' [redacted]'.repeat(4)
    assert.equal(lines.length, 2)
    assert.deepEqual(lines[0], { level: 'info', callId, message, function: 'register-business' })
    assert.equal(lines[1].callId, callId)
    assert.ok(lines[1].message === expected, 'the log message must keep ordinary text and redact credential values')
    assert.ok(lines[1].fields?.[encodeURIComponent(mounted.credentials.password)] === expected,
      'a nested field must keep its name and redact its string value')
    assert.ok(problem.detail === expected && problem.stack === expected, 'failure diagnostics must redact credential values')
  })
}

test('the reference host limits concurrency by caller and by function', async t => {
  const manifest = manifestFor(['register-business', 'check-business'])
  manifest.functions[0].concurrency = { perCaller: 1, total: 2 }
  const module = name => `
    export default {
      name: '${name}',
      async handle(request) {
        if (request.headers.has('x-test-hold')) {
          globalThis.referenceEntered()
          await globalThis.referenceHeld
        }
        return Response.json({ name: '${name}' })
      },
      notStarted(request) {
        const callId = request.headers.get('registry-call-id')
        return Response.json({ code: 'function.not-started', traceId: callId }, {
          status: 503, headers: { 'retry-after': '1', 'registry-call-id': callId },
        })
      },
    }
  `
  const { host } = await start(t, await fixture(t, { manifest, module }))
  const hold = Promise.withResolvers()
  globalThis.referenceHeld = hold.promise
  const callId = 'd'.repeat(32)
  function send(subject, { path = route, issuer = publicOrigin, held = false } = {}) {
    const caller = { kind: 'person', via: 'page', person: { subject, issuer, signInKind: 'registrar', claims: {} } }
    return fetch(host.functionsOrigin + path, { headers: {
      'registry-call-caller': Buffer.from(JSON.stringify(caller)).toString('base64url'),
      'registry-call-id': callId,
      ...held && { 'x-test-hold': '1' },
    } })
  }

  async function refuse(response) {
    assert.equal(response.status, 503)
    assert.equal(response.headers.get('retry-after'), '1')
    assert.equal(response.headers.get('registry-call-id'), callId)
    assert.deepEqual(await response.json(), { code: 'function.not-started', traceId: callId })
  }

  const pending = []
  async function startHeld(issuer) {
    const entered = Promise.withResolvers()
    globalThis.referenceEntered = entered.resolve
    const response = send('registrar-1', { issuer, held: true })
    pending.push(response)
    await Promise.race([entered.promise, response.then(value => assert.fail('Held call answered ' + value.status))])
  }
  try {
    await startHeld(publicOrigin)
    await refuse(await send('registrar-1'))
    await startHeld('https://second-issuer.example.test')
    await refuse(await send('registrar-2'))
    assert.equal((await send('registrar-1', { path: '/api/functions/check-business' })).status, 200)
  } finally {
    hold.resolve()
    for (const response of await Promise.all(pending)) assert.equal(response.status, 200)
    delete globalThis.referenceEntered
    delete globalThis.referenceHeld
  }
  assert.equal((await send('registrar-1')).status, 200)
})

test('each machine or Coordinator client gets its own per-caller slot', async t => {
  const manifest = manifestFor(['register-business'])
  manifest.functions[0].concurrency = { perCaller: 1, total: 3 }
  const module = functionModule(`async request => {
    if (await request.text() === 'hold') {
      globalThis.referenceEntered()
      await globalThis.referenceHeld
    }
    return new Response('finished')
  }`)
  const { host } = await start(t, await fixture(t, { manifest, module }))
  const hold = Promise.withResolvers()
  const entered = Promise.withResolvers()
  globalThis.referenceHeld = hold.promise
  globalThis.referenceEntered = entered.resolve
  const machineCall = (via, clientId, body) => post(host.functionsOrigin, {
    body, platform: { 'registry-call-caller': Buffer.from(JSON.stringify({
      kind: 'service', via, role: null, clientId,
    })).toString('base64url') },
  })
  const pending = machineCall('machine', 'first-client', 'hold')
  try {
    await entered.promise
    const sameClient = await machineCall('machine', 'first-client', 'second')
    assert.equal(sameClient.status, 503)
    assert.equal(sameClient.headers.get('retry-after'), '1')
    assert.equal((await machineCall('machine', 'different-client', 'second')).status, 200)
    assert.equal((await machineCall('coordinator', 'coordinator-client', 'second')).status, 200)
  } finally {
    hold.resolve()
    await pending
    delete globalThis.referenceHeld
    delete globalThis.referenceEntered
  }
})

// The caller Session's webhook check names for every verified delivery.
const webhookHeader = Buffer.from(JSON.stringify({
  kind: 'service', via: 'webhook', role: null, clientId: 'webhook',
})).toString('base64url')

test('a webhook delivery is a service caller: its own slot, its kind in the outcome and 503 Retry-After: 1 on timeout', { timeout: 60_000 }, async t => {
  const manifest = manifestFor(['register-business'])
  manifest.functions[0].concurrency = { perCaller: 1, total: 3 }
  const callId = 'b'.repeat(32)
  const module = functionModule(`async request => {
    const body = await request.text()
    if (body === 'hold') {
      globalThis.referenceEntered()
      await globalThis.referenceHeld
    }
    if (body === 'late') {
      // The answer stream ends at a real deadline.
      const deadline = AbortSignal.timeout(10)
      return new Response(new ReadableStream({
        pull(controller) {
          return new Promise(resolve => deadline.addEventListener('abort', () => {
            controller.error(deadline.reason)
            resolve()
          }, { once: true }))
        },
      }))
    }
    return new Response('finished')
  }`)
  const { host, outcomes } = await start(t, await fixture(t, { manifest, module }))
  const delivery = (body, platform = {}) => post(host.functionsOrigin, {
    body, authorization: null, platform: { 'registry-call-caller': webhookHeader, 'registry-call-id': callId, ...platform },
  })
  const assertRetryableTimeout = async (response, outcomeUnknown) => {
    assert.equal(response.status, 503)
    assert.equal(response.headers.get('retry-after'), '1')
    assert.equal(response.headers.get('registry-call-id'), callId)
    assert.equal(response.headers.get('registry-function-outcome'), outcomeUnknown ? 'unknown' : null)
    assert.deepEqual(await response.json(), {
      type: 'https://id.registrystack.org/problems/registry-platform/function/timeout',
      title: 'Function timed out', status: 503, code: 'function.timeout',
      detail: 'The function did not answer in time.', traceId: callId, outcomeUnknown,
    })
  }

  await assertRetryableTimeout(await delivery('{}', { 'registry-call-timeout': '0' }), false)
  await assertRetryableTimeout(await delivery('late'), true)

  const hold = Promise.withResolvers()
  const entered = Promise.withResolvers()
  globalThis.referenceHeld = hold.promise
  globalThis.referenceEntered = entered.resolve
  const pending = delivery('hold')
  try {
    await entered.promise
    const second = await delivery('second')
    assert.equal(second.status, 503)
    assert.equal(second.headers.get('retry-after'), '1')
    await second.body?.cancel()
    // A call that names no caller does not share the webhook caller's slot.
    assert.equal((await post(host.functionsOrigin, { body: 'second' })).status, 200)
  } finally {
    hold.resolve()
    assert.equal((await pending).status, 200)
    delete globalThis.referenceHeld
    delete globalThis.referenceEntered
  }
  assert.deepEqual(outcomes, [
    { function: 'register-business', caller: 'webhook', status: 503 },
    { function: 'register-business', caller: 'webhook', status: 503 },
    { function: 'register-business', caller: 'webhook', status: 503 },
    { function: 'register-business', caller: 'page', status: 200 },
    { function: 'register-business', caller: 'webhook', status: 200 },
  ])
})

test('each binding receives its manifest limits and bodies up to its byte limit', async t => {
  const manifest = manifestFor(['register-business', 'check-business'])
  Object.assign(manifest.functions[0], { timeoutSeconds: 3, bodyBytes: 4 })
  Object.assign(manifest.functions[1], { timeoutSeconds: 19, bodyBytes: 8 * 1024 * 1024 })
  const module = functionModule(`async (request, { limits }) => Response.json({
    limits, length: (await request.arrayBuffer()).byteLength,
  })`)
  const { host } = await start(t, await fixture(t, { manifest, module }))
  const small = await post(host.functionsOrigin, { body: 'éé' })
  assert.equal(small.status, 200)
  assert.deepEqual(await small.json(), { limits: { timeoutSeconds: 3, bodyBytes: 4 }, length: 4 })
  const large = await post(host.functionsOrigin, {
    path: '/api/functions/check-business', body: 'x'.repeat(8 * 1024 * 1024),
  })
  assert.equal(large.status, 200)
  assert.deepEqual(await large.json(), {
    limits: { timeoutSeconds: 19, bodyBytes: 8 * 1024 * 1024 }, length: 8 * 1024 * 1024,
  })
})

for (const productCalls of [false, true]) {
  test(`each binding receives frozen stream limits only when its manifest item declares them (productCalls=${productCalls})`, async t => {
    const manifest = manifestFor(['register-business', 'check-business', 'list-businesses'])
    manifest.functions[0].stream = { idleSeconds: 1, maximumSeconds: 900, productCalls }
    manifest.functions[1].timeoutSeconds = 1
    manifest.functions[1].stream = { idleSeconds: 900, maximumSeconds: 1, productCalls }
    const { host } = await start(t, await fixture(t, { manifest }))
    for (const { id, timeoutSeconds, bodyBytes, stream } of manifest.functions) {
      const response = await post(host.functionsOrigin, { path: '/api/functions/' + id })
      await response.arrayBuffer()
      assert.equal(response.status, 200, id)
      const { limits } = globalThis.referenceHosts.at(-1)
      assert.ok(Object.isFrozen(limits), id)
      if (stream) {
        assert.deepEqual(limits, { timeoutSeconds, bodyBytes, stream }, id)
        assert.ok(Object.isFrozen(limits.stream), id)
      } else {
        assert.deepEqual(limits, { timeoutSeconds, bodyBytes }, id)
      }
    }
  })
}

test('the host frees the function slots after a refused body and a handler error', async t => {
  const manifest = manifestFor(['register-business'])
  Object.assign(manifest.functions[0], { bodyBytes: 4, concurrency: { perCaller: 1, total: 1 } })
  const module = functionModule(`async (request, { limits }) => {
    const body = await request.text()
    if (Buffer.byteLength(body) > limits.bodyBytes) {
      return Response.json({ code: 'function.body-too-large' }, { status: 413, headers: {
        'content-type': 'application/problem+json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
      } })
    }
    if (body === 'fail') throw new Error('synthetic handler error')
    return new Response(null, { status: 200 })
  }`)
  const { host } = await start(t, await fixture(t, { manifest, module }))
  await assertProblem(await post(host.functionsOrigin, { body: 'ééé' }), 413, 'function.body-too-large')
  assert.equal((await post(host.functionsOrigin, { body: '{}' })).status, 200)
  await assertProblem(await post(host.functionsOrigin, { body: 'fail' }), 500, 'function.failed')
  assert.equal((await post(host.functionsOrigin, { body: '{}' })).status, 200)
})

test('the host declines a call whose platform budget is gone before entering the binding', async t => {
  const { host, outcomes } = await start(t, await fixture(t))
  const response = await post(host.functionsOrigin, { platform: {
    'registry-call-id': 'a'.repeat(32), 'registry-call-timeout': '0',
  } })
  await assertProblem(response, 504, 'function.timeout')
  assert.equal(globalThis.referenceCalls.length, 0)
  assert.deepEqual(outcomes.map(outcome => outcome.status), [504])
})

test('the host frees the function slots when the client aborts a partial request body', { timeout: 60_000 }, async t => {
  const manifest = manifestFor(['register-business'])
  manifest.functions[0].concurrency = { perCaller: 1, total: 1 }
  const module = functionModule(`async request => {
    if (request.headers.has('x-test-partial')) globalThis.referencePartialSignal = request.signal
    await request.text()
    return new Response(null, { status: 200 })
  }`)
  const { host } = await start(t, await fixture(t, { manifest, module }))
  const faults = t.mock.method(console, 'error', () => {})
  const headers = { 'content-length': '2', 'x-test-partial': '1' }
  const request = httpRequest(host.functionsOrigin + route, { method: 'POST', headers })
  t.after(() => {
    request.destroy()
    delete globalThis.referencePartialSignal
  })
  request.on('error', error => assert.equal(error.code, 'ECONNRESET'))
  request.write('{')

  // Confirm the partial body holds the slot before breaking the connection.
  async function until(status) {
    for (let attempt = 0; attempt < 100; attempt++) {
      const response = await post(host.functionsOrigin, { body: '{}' })
      await response.body?.cancel()
      if (response.status === status) return
      await delay(10)
    }
    assert.fail('The function did not answer ' + status)
  }
  await until(503)
  assert.equal(globalThis.referencePartialSignal?.aborted, false)
  const closed = new Promise(resolve => request.once('close', resolve))
  request.destroy()
  await closed
  await until(200)
  assert.equal(globalThis.referencePartialSignal.aborted, true)
  // The abort freed the slot, not the function's ten-second deadline.
  assert.notEqual(globalThis.referencePartialSignal.reason?.name, 'TimeoutError')
  assert.ok(faults.mock.calls.every(({ arguments: args }) =>
    args[0] === 'The reference host could not answer a request.'))
})

// A function that answers with as many bytes as the page asks for.
const sizedModule = functionModule('async request => new Response(new Uint8Array((await request.json()).size))')

test('a page receives every byte at and above 4 MiB without a declared length', async t => {
  const { host, outcomes } = await start(t, await fixture(t, { module: sizedModule }))
  const limit = 4 * 1024 * 1024
  for (const size of [limit, limit + 1]) {
    const answer = await rawRequest(host.functionsOrigin, { body: { size } })
    assert.equal(answer.status, 200)
    assert.equal(answer.headers['content-encoding'], undefined)
    assert.equal(answer.headers['registry-function-outcome'], undefined)
    assertRawBytesEqual(answer.body, Buffer.alloc(size), 'plain answer')
  }
  assert.deepEqual(outcomes.map(outcome => outcome.status), [200, 200])
})

test('a collection timeout reports the call ID on the binding answer', async t => {
  const callId = 'e'.repeat(32)
  const module = functionModule(`async () => new Response(new ReadableStream({
    pull(controller) {
      controller.error(new DOMException('Synthetic stream timeout.', 'TimeoutError'))
    },
  }), { headers: { 'registry-call-id': '${callId}' } })`)
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  const response = await post(host.functionsOrigin)
  assert.equal(response.status, 504)
  assert.equal(response.headers.get('registry-call-id'), callId)
  assert.deepEqual(await response.json(), {
    type: 'https://id.registrystack.org/problems/registry-platform/function/timeout',
    title: 'Function timed out', status: 504, code: 'function.timeout',
    detail: 'The function did not answer in time.', traceId: callId, outcomeUnknown: true,
  })
  assert.deepEqual(outcomes.map(outcome => outcome.status), [504])
})

// The host relays encoded function answers as received with Content-Encoding intact, without
// decoding or re-encoding, even when the wire bytes exceed 4 MiB.
test('a page gets an encoded function answer with original bytes and Content-Encoding across 4 MiB', async t => {
  const limit = 4 * 1024 * 1024
  const module = functionModule(`async request => {
      const { size = 0, coding, kind = 'encode', seed } = await request.json()
      const makeInput = () => {
        if (seed === undefined) return Buffer.alloc(size, 'x')
        const bytes = Buffer.allocUnsafe(size)
        let state = seed >>> 0
        for (let index = 0; index < size; index++) {
          state = (Math.imul(state, 1664525) + 1013904223) >>> 0
          bytes[index] = state >>> 24
        }
        return bytes
      }
      let body
      if (kind === 'corrupt') {
        body = Buffer.from('not a gzip stream')
      } else if (kind === 'raw') {
        body = makeInput()
      } else if (kind === 'deflate-raw') {
        body = deflateRawSync(makeInput())
      } else {
        body = makeInput()
        for (const step of coding.split(',').map(name => name.trim())) {
          const encoder = encoders[step.toLowerCase()]
          if (encoder) body = encoder(body)
        }
      }
      return new Response(body, { headers: {
        'content-type': 'text/plain', 'content-encoding': coding, 'content-length': String(body.length),
      } })
    }`, `
    import { brotliCompressSync, deflateRawSync, deflateSync, gzipSync, zstdCompressSync } from 'node:zlib'
    const encoders = {
      gzip: gzipSync,
      'x-gzip': gzipSync,
      deflate: deflateSync,
      'deflate-raw': deflateRawSync,
      br: brotliCompressSync,
      zstd: zstdCompressSync,
    }
  `)
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  const callId = 'b'.repeat(32)
  const expectedStatuses = []
  const call = (payload, extraHeaders = {}) => rawRequest(host.functionsOrigin, {
    headers: { 'content-type': 'application/json', 'registry-call-id': callId, ...extraHeaders },
    body: payload,
  })

  // Compressible payloads at and above 4 MiB decoded stay well under 4 MiB on the wire and pass.
  for (const [label, size] of [['gzip decoded at 4 MiB', limit], ['gzip decoded past 4 MiB', limit + 1]]) {
    const expected = gzipSync(Buffer.alloc(size, 'x'))
    assert.ok(expected.length < limit, `${label}: expected wire payload below 4 MiB`)
    const answer = await call({ size, coding: 'gzip' })
    assert.equal(answer.status, 200, label)
    assert.equal(answer.headers['content-type'], 'text/plain', label)
    assert.equal(answer.headers['content-encoding'], 'gzip', label)
    assert.equal(answer.headers['content-length'], String(expected.length), label)
    assertRawBytesEqual(answer.body, expected, label)
    expectedStatuses.push(200)
  }

  // Known, stacked, case-preserved and unknown codings pass with original bytes and header.
  const knownEncoders = {
    gzip: gzipSync,
    'x-gzip': gzipSync,
    deflate: deflateSync,
    br: brotliCompressSync,
    zstd: zstdCompressSync,
  }
  for (const [label, payload, expected] of [
    ['br', { size: 64, coding: 'br' }, brotliCompressSync(Buffer.alloc(64, 'x'))],
    ['zstd', { size: 64, coding: 'zstd' }, zstdCompressSync(Buffer.alloc(64, 'x'))],
    ['deflate', { size: 64, coding: 'deflate' }, deflateSync(Buffer.alloc(64, 'x'))],
    ['deflate raw', { size: 64, coding: 'deflate', kind: 'deflate-raw' }, deflateRawSync(Buffer.alloc(64, 'x'))],
    ['stacked gzip, deflate', { size: 64, coding: 'gzip, deflate' }, deflateSync(gzipSync(Buffer.alloc(64, 'x')))],
    ['uppercase GZIP', { size: 64, coding: 'GZIP' }, knownEncoders.gzip(Buffer.alloc(64, 'x'))],
    ['unknown compress', { size: 64, coding: 'compress' }, Buffer.alloc(64, 'x')],
    ['unknown x-custom-coding', { size: 64, coding: 'x-custom-coding' }, Buffer.alloc(64, 'x')],
    ['mixed gzip, compress', { size: 64, coding: 'gzip, compress' }, gzipSync(Buffer.alloc(64, 'x'))],
    ['corrupt gzip', { coding: 'gzip', kind: 'corrupt' }, Buffer.from('not a gzip stream')],
  ]) {
    const answer = await call(payload)
    assert.equal(answer.status, 200, label)
    assert.equal(answer.headers['content-type'], 'text/plain', label)
    assert.equal(answer.headers['content-encoding'], payload.coding, label)
    assert.equal(answer.headers['content-length'], String(expected.length), label)
    assertRawBytesEqual(answer.body, expected, label)
    expectedStatuses.push(200)
  }

  // Exercise both sides of 4 MiB on the wire, independently of the decoded size.
  const overWireSample = gzipSync(deterministicBytes(limit - 64, 0x3030_0012))
  assert.ok(overWireSample.length > limit, 'incompressible gzip sample must exceed 4 MiB on the wire')
  for (const [label, payload, expected] of [
    ['exact 4 MiB wire', { size: limit, kind: 'raw', seed: 0x3030_0011 }, deterministicBytes(limit, 0x3030_0011)],
    ['incompressible gzip over 4 MiB wire with decoded under 4 MiB', { size: limit - 64, seed: 0x3030_0012 }, overWireSample],
    ['raw 4 MiB + 1 with gzip header', { size: limit + 1, kind: 'raw', seed: 0x3030_0013 }, deterministicBytes(limit + 1, 0x3030_0013)],
  ]) {
    const answer = await call({ ...payload, coding: 'gzip' })
    assert.equal(answer.status, 200, label)
    assert.equal(answer.headers['content-encoding'], 'gzip', label)
    assert.equal(answer.headers['content-type'], 'text/plain', label)
    assert.equal(answer.headers['content-length'], String(expected.length), label)
    assert.equal(answer.headers['registry-function-outcome'], undefined, label)
    assertRawBytesEqual(answer.body, expected, label)
    expectedStatuses.push(200)
  }

  assert.deepEqual(outcomes.map(outcome => outcome.status), expectedStatuses)
})

test('the host forwards Accept-Encoding unchanged including absence, on page and public calls', async t => {
  const module = functionModule(`request => Response.json({
      hasAcceptEncoding: request.headers.has('accept-encoding'),
      acceptEncoding: request.headers.get('accept-encoding'),
      hasCookie: request.headers.has('cookie'),
    })`)
  const { host } = await start(t, await fixture(t, { module }))
  const publicCaller = Buffer.from(JSON.stringify({ kind: 'public', via: 'public' })).toString('base64url')

  for (const [label, extraHeaders] of [
    ['page call', {}],
    ['public call', { 'registry-call-caller': publicCaller, cookie: 'visitor=synthetic' }],
  ]) {
    for (const acceptEncoding of ['br, gzip;q=0.8', 'identity', 'x-custom', 'gzip, deflate, zstd']) {
      const answer = await rawRequest(host.functionsOrigin, {
        headers: { ...extraHeaders, 'accept-encoding': acceptEncoding },
        body: '{}',
      })
      assert.equal(answer.status, 200, `${label} ${acceptEncoding}`)
      const seen = JSON.parse(answer.body.toString('utf8'))
      assert.equal(seen.hasAcceptEncoding, true, `${label} ${acceptEncoding} presence`)
      assert.equal(seen.acceptEncoding, acceptEncoding, `${label} ${acceptEncoding} value`)
      if (label === 'public call') assert.equal(seen.hasCookie, false, 'public call must still strip cookie')
    }
    const omitted = await rawRequest(host.functionsOrigin, { headers: extraHeaders, body: '{}' })
    assert.equal(omitted.status, 200, `${label} omitted`)
    const seen = JSON.parse(omitted.body.toString('utf8'))
    assert.equal(seen.hasAcceptEncoding, false, `${label} omitted presence`)
    assert.equal(seen.acceptEncoding, null, `${label} omitted value`)
    if (label === 'public call') assert.equal(seen.hasCookie, false, 'public call must still strip cookie')
  }
})

test('the host drops ruled hop-by-hop headers, keeps Content-Encoding and outcome headers, and frames exact byte length', async t => {
  const payload = gzipSync(Buffer.from('encoded response body'))
  const callId = 'c'.repeat(32)
  const module = functionModule(`async request => {
      const { status = 200, outcome } = await request.json()
      const headers = new Headers([
        ['content-type', 'text/plain'],
        ['content-encoding', 'gzip'],
        ['content-length', String(body.length)],
        ['connection', 'keep-alive, x-function-note'],
        ['keep-alive', 'timeout=5, max=100'],
        ['proxy-connection', 'keep-alive'],
        ['te', 'trailers'],
        ['trailer', 'x-checksum'],
        ['transfer-encoding', 'chunked'],
        ['upgrade', 'h2c'],
        ['x-function-note', 'kept'],
        ['registry-call-id', '${callId}'],
        ['set-cookie', 'pref=compact; Path=/api/functions/register-business; HttpOnly; Secure; SameSite=Strict'],
      ])
      if (outcome !== undefined) headers.set('registry-function-outcome', outcome)
      return new Response(body, { status, headers })
    }`, `
    import { gzipSync } from 'node:zlib'
    const body = gzipSync(Buffer.from('encoded response body'))
  `)
  const { host } = await start(t, await fixture(t, { module }))

  // Page call with 409 and binding outcome marker.
  const marked = await rawRequest(host.functionsOrigin, {
    headers: { 'content-type': 'application/json', 'registry-function-outcome': 'spoofed' },
    body: { status: 409, outcome: 'unknown' },
  })
  assert.equal(marked.status, 409)
  assert.equal(marked.headers['content-encoding'], 'gzip')
  assert.equal(marked.headers['content-length'], String(payload.length))
  assert.equal(marked.headers['x-function-note'], 'kept')
  assert.equal(marked.headers['registry-call-id'], callId)
  assert.equal(marked.headers['registry-function-outcome'], 'unknown')
  assert.deepEqual(marked.headers['set-cookie'], [
    'pref=compact; Path=/api/functions/register-business; HttpOnly; Secure; SameSite=Strict',
  ])
  for (const dropped of ['keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']) {
    assert.equal(marked.headers[dropped], undefined, `hop-by-hop header ${dropped} must be dropped`)
  }
  assert.equal(String(marked.headers.connection ?? '').toLowerCase().includes('x-function-note'), false,
    'function connection header must not pass through')
  assertRawBytesEqual(marked.body, payload, 'hop-by-hop 409 gzip')

  // Public call keeps Content-Encoding and raw bytes while still stripping internal/cookie/hop-by-hop headers.
  const publicCaller = Buffer.from(JSON.stringify({ kind: 'public', via: 'public' })).toString('base64url')
  const pub = await rawRequest(host.functionsOrigin, {
    headers: { 'content-type': 'application/json', 'registry-call-caller': publicCaller },
    body: { status: 200, outcome: 'unknown' },
  })
  assert.equal(pub.status, 200)
  assert.equal(pub.headers['content-encoding'], 'gzip')
  assert.equal(pub.headers['content-length'], String(payload.length))
  assert.equal(pub.headers['cache-control'], 'no-store')
  assert.equal(pub.headers['x-function-note'], 'kept')
  for (const stripped of ['set-cookie', 'registry-call-id', 'registry-function-outcome',
    'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']) {
    assert.equal(pub.headers[stripped], undefined, `public answer must strip ${stripped}`)
  }
  assertRawBytesEqual(pub.body, payload, 'public gzip')
})

test('bodyless responses (204, 205, 304 and HEAD) keep Content-Encoding, drop hop-by-hop and stale Content-Length, and cancel streams', async t => {
  const module = functionModule(`async request => {
      const status = Number(request.headers.get('x-test-status') ?? '200')
      const body = status === 200
        ? new ReadableStream({
            start(controller) { controller.enqueue(new Uint8Array([1, 2, 3])) },
            cancel() { globalThis.referenceBodylessCancelled?.push(request.method + ':' + status) },
          })
        : null
      return new Response(body, {
        status,
        headers: {
          'content-encoding': 'gzip',
          'content-length': '99',
          'keep-alive': 'timeout=5',
          'proxy-connection': 'keep-alive',
          te: 'trailers',
          trailer: 'x-checksum',
          'transfer-encoding': 'chunked',
          upgrade: 'h2c',
          'x-function-note': 'kept',
        },
      })
    }`)
  const { host } = await start(t, await fixture(t, { module }))
  globalThis.referenceBodylessCancelled = []
  t.after(() => { delete globalThis.referenceBodylessCancelled })

  for (const [method, status, expectedLength] of [
    ['POST', 204, undefined],
    ['POST', 205, '0'],
    ['POST', 304, undefined],
    ['HEAD', 200, undefined],
  ]) {
    const answer = await rawRequest(host.functionsOrigin, {
      method,
      headers: { 'x-test-status': String(status) },
      ...(method === 'POST' ? { body: '' } : {}),
    })
    assert.equal(answer.status, status, `${method} ${status}`)
    assert.equal(answer.body.length, 0, `${method} ${status} must have empty body`)
    assert.equal(answer.headers['content-encoding'], 'gzip', `${method} ${status} keeps content-encoding`)
    assert.equal(answer.headers['content-length'], expectedLength, `${method} ${status} length framing`)
    assert.equal(answer.headers['x-function-note'], 'kept', `${method} ${status} keeps ordinary header`)
    for (const dropped of ['keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']) {
      assert.equal(answer.headers[dropped], undefined, `${method} ${status} drops ${dropped}`)
    }
  }
  assert.deepEqual(globalThis.referenceBodylessCancelled, ['HEAD:200'])
})

test('unencoded_500_failure_problem_is_scrubbed', async t => {
  const secrets = await mkdtemp(join(tmpdir(), 'reference-host-scrub-'))
  t.after(() => rm(secrets, { recursive: true }))
  const canarySecret = 'synthetic-secret-value-longer-than-redacted-marker'
  await writeFile(join(secrets, 'api-key'), canarySecret + '\n', { mode: 0o600 })
  const manifest = manifestFor(['register-business'])
  manifest.functions[0].secrets = ['api-key']

  const detail = `upstream failed with ${canarySecret} and Bearer synthetic.opaque.token`
  const failedJson = JSON.stringify({ code: 'function.failed', detail, message: detail, stack: detail })
  const otherCodeJson = JSON.stringify({ code: 'function.other', detail })
  const gzippedFailedJson = gzipSync(Buffer.from(failedJson))

  const module = functionModule(`async (request, host) => {
      const mode = request.headers.get('x-test-mode')
      const detail = 'upstream failed with ' + host.secrets['api-key'] + ' and Bearer synthetic.opaque.token'
      const failedJson = JSON.stringify({ code: 'function.failed', detail, message: detail, stack: detail })
      const otherCodeJson = JSON.stringify({ code: 'function.other', detail })
      const answer = (body, init) => {
        const response = new Response(body, init)
        response.headers.set('content-length', String(Buffer.byteLength(body)))
        return response
      }
      if (mode === 'unencoded-500') {
        return answer(failedJson, {
          status: 500,
          headers: { 'content-type': 'application/problem+json' },
        })
      }
      if (mode === 'identity-500') {
        return answer(failedJson, {
          status: 500,
          headers: {
            'content-type': 'application/problem+json; charset=utf-8',
            'content-encoding': 'identity',
          },
        })
      }
      if (mode === 'gzip-500') {
        const body = gzipSync(Buffer.from(failedJson))
        return answer(body, {
          status: 500,
          headers: {
            'content-type': 'application/problem+json',
            'content-encoding': 'gzip',
            'registry-function-outcome': 'unknown',
          },
        })
      }
      if (mode === 'gzip-plaintext-500') {
        return answer(failedJson, {
          status: 500,
          headers: { 'content-type': 'application/problem+json', 'content-encoding': 'gzip' },
        })
      }
      if (mode === 'custom-500') {
        return answer(failedJson, {
          status: 500,
          headers: { 'content-type': 'application/problem+json', 'content-encoding': 'x-custom' },
        })
      }
      if (mode === 'unencoded-400') {
        return answer(failedJson, {
          status: 400,
          headers: { 'content-type': 'application/problem+json' },
        })
      }
      if (mode === 'text-500') {
        return answer(failedJson, {
          status: 500,
          headers: { 'content-type': 'text/plain' },
        })
      }
      if (mode === 'other-code-500') {
        return answer(otherCodeJson, {
          status: 500,
          headers: { 'content-type': 'application/problem+json' },
        })
      }
      if (mode === 'invalid-json-500') {
        return answer('{not valid json', {
          status: 500,
          headers: { 'content-type': 'application/problem+json' },
        })
      }
      return new Response(null, { status: 204 })
    }`, "import { gzipSync } from 'node:zlib'")

  const { host } = await start(t, await fixture(t, { manifest, module }), { secretsDir: secrets })
  const callMode = mode => rawRequest(host.functionsOrigin, { headers: { 'x-test-mode': mode }, body: '' })

  // Unencoded 500 application/problem+json (absent or identity Content-Encoding) is scrubbed and
  // the host drops the original Content-Length when the scrub changes the body.
  for (const [mode, expectedEncoding] of [['unencoded-500', undefined], ['identity-500', 'identity']]) {
    const answer = await callMode(mode)
    assert.equal(answer.status, 500, mode)
    assert.equal(answer.headers['content-encoding'], expectedEncoding, mode)
    assert.notEqual(answer.body.length, Buffer.byteLength(failedJson), `${mode}: scrubbed length should differ from raw`)
    const text = answer.body.toString('utf8')
    assert.equal(text.includes(canarySecret), false, `${mode}: secret must be redacted`)
    assert.equal(text.includes('synthetic.opaque.token'), false, `${mode}: bearer token must be redacted`)
    const parsed = JSON.parse(text)
    assert.equal(parsed.code, 'function.failed', mode)
    assert.equal(parsed.detail, 'upstream failed with [redacted] and [redacted]', mode)
    assert.equal(parsed.message, 'upstream failed with [redacted] and [redacted]', mode)
    assert.equal(parsed.stack, 'upstream failed with [redacted] and [redacted]', mode)
    assert.equal(answer.headers['content-length'], undefined, mode)
  }

  // Encoded 500 application/problem+json passes through untouched without decoding or scrubbing.
  const gzipAnswer = await callMode('gzip-500')
  assert.equal(gzipAnswer.status, 500)
  assert.equal(gzipAnswer.headers['content-type'], 'application/problem+json')
  assert.equal(gzipAnswer.headers['content-encoding'], 'gzip')
  assert.equal(gzipAnswer.headers['registry-function-outcome'], 'unknown')
  assert.equal(gzipAnswer.headers['content-length'], String(gzippedFailedJson.length))
  assertRawBytesEqual(gzipAnswer.body, gzippedFailedJson, 'gzip-500')

  for (const [mode, coding] of [['gzip-plaintext-500', 'gzip'], ['custom-500', 'x-custom']]) {
    const answer = await callMode(mode)
    assert.equal(answer.status, 500, mode)
    assert.equal(answer.headers['content-encoding'], coding, mode)
    assert.equal(answer.headers['content-length'], String(Buffer.byteLength(failedJson)), mode)
    assertRawBytesEqual(answer.body, Buffer.from(failedJson), mode)
  }

  // Controls: non-500, non-problem content-type, non-function.failed code, and invalid JSON pass untouched.
  for (const [mode, status, expected] of [
    ['unencoded-400', 400, Buffer.from(failedJson)],
    ['text-500', 500, Buffer.from(failedJson)],
    ['other-code-500', 500, Buffer.from(otherCodeJson)],
    ['invalid-json-500', 500, Buffer.from('{not valid json')],
  ]) {
    const answer = await callMode(mode)
    assert.equal(answer.status, status, mode)
    assert.equal(answer.headers['content-encoding'], undefined, mode)
    assert.equal(answer.headers['content-length'], String(expected.length), mode)
    assertRawBytesEqual(answer.body, expected, mode)
  }
})

// Hold back the last byte until the caller has seen the first chunk. Release it even
// on a buffering host so a failed assertion cannot leave the listener draining.
async function withOpenAnswer(host, bytes, check) {
  const finish = Promise.withResolvers()
  const cancelled = new AbortController()
  const guard = AbortSignal.timeout(5_000)
  guard.addEventListener('abort', finish.resolve, { once: true })
  globalThis.referenceAnswerBody = new ReadableStream({
    async start(controller) {
      controller.enqueue(bytes.subarray(0, -1))
      await finish.promise
      if (cancelled.signal.aborted) return
      controller.enqueue(bytes.subarray(-1))
      controller.close()
    },
    cancel() { cancelled.abort() },
  })
  const request = httpRequest(host.functionsOrigin + route, { agent: false })
  try {
    request.end()
    const [answer] = await once(request, 'response')
    const chunks = []
    for await (const chunk of answer) {
      chunks.push(chunk)
      if (chunks.length !== 1) continue
      assert.equal(guard.aborted, false, 'the host waited for the whole answer')
      await check(answer)
      if (answer.destroyed) {
        if (!cancelled.signal.aborted) await once(cancelled.signal, 'abort', { signal: guard })
        return
      }
      finish.resolve()
    }
    assertRawBytesEqual(Buffer.concat(chunks), bytes, 'streamed answer')
  } finally {
    guard.removeEventListener('abort', finish.resolve)
    finish.resolve()
    request.destroy()
    delete globalThis.referenceAnswerBody
  }
}

test('encoded_500_passes_unread', async t => {
  const module = functionModule(`() => new Response(globalThis.referenceAnswerBody, {
    status: 500, headers: {
      'content-type': 'application/problem+json', 'content-encoding': 'gzip', 'registry-function-outcome': 'unknown',
    },
  })`)
  const { host } = await start(t, await fixture(t, { module }))
  const bytes = gzipSync(JSON.stringify({ code: 'function.failed', detail: 'encoded problem' }))
  await withOpenAnswer(host, bytes, answer => {
    assert.equal(answer.statusCode, 500)
    assert.equal(answer.headers['content-type'], 'application/problem+json')
    assert.equal(answer.headers['content-encoding'], 'gzip')
    assert.equal(answer.headers['registry-function-outcome'], 'unknown')
  })
})

test('oversized_500_problem_becomes_the_hosts_own_failure', async t => {
  const manifest = manifestFor(['register-business'])
  const problem = { code: 'function.failed', detail: 'synthetic diagnostic' }
  manifest.functions[0].bodyBytes = Buffer.byteLength(JSON.stringify(problem)) - 1
  const module = functionModule(`() => Response.json(${JSON.stringify(problem)}, {
    status: 500, headers: { 'content-type': 'application/problem+json' },
  })`)
  const { host } = await start(t, await fixture(t, { manifest, module }))
  const callId = 'c'.repeat(32)
  const answer = await post(host.functionsOrigin, { body: '', platform: { 'registry-call-id': callId } })
  assert.equal(answer.status, 500)
  assert.equal(answer.headers.get('content-type'), 'application/problem+json')
  const failure = await answer.json()
  assert.equal(failure.code, 'function.failed')
  assert.equal(failure.outcomeUnknown, true)
  assert.equal(failure.traceId, callId)
  assert.equal(answer.headers.get('registry-call-id'), callId)
  assert.equal(answer.headers.get('registry-function-outcome'), 'unknown')
  assert.doesNotMatch(JSON.stringify(failure), /synthetic diagnostic/u)
})

test('encoded answer timeouts return unencoded problems and release slots', { timeout: 60_000 }, async t => {
  const manifest = manifestFor(['register-business'])
  manifest.functions[0].concurrency = { perCaller: 1, total: 1 }
  const callId = 'f'.repeat(32)
  const module = functionModule(`async request => {
      const mode = request.headers.get('x-test-mode')
      if (mode === 'timeout') {
        return new Response(new ReadableStream({
          pull(controller) {
            controller.error(new DOMException('Synthetic encoded timeout.', 'TimeoutError'))
          },
        }), { headers: { 'content-encoding': 'gzip', 'registry-call-id': '${callId}' } })
      }
      return new Response(Buffer.from('ok'), { headers: { 'content-type': 'text/plain' } })
    }`)
  const { host, outcomes } = await start(t, await fixture(t, { manifest, module }))

  const pageTimeout = await rawRequest(host.functionsOrigin, { headers: { 'x-test-mode': 'timeout' }, body: '' })
  assert.equal(pageTimeout.status, 504)
  assert.equal(pageTimeout.headers['content-encoding'], undefined)
  assert.equal(pageTimeout.headers['content-type'], 'application/problem+json')
  assert.equal(pageTimeout.headers['registry-call-id'], callId)
  assert.equal(pageTimeout.headers['registry-function-outcome'], 'unknown')
  assert.equal(JSON.parse(pageTimeout.body.toString('utf8')).code, 'function.timeout')

  const coordTimeout = await rawRequest(host.functionsOrigin, {
    headers: { 'x-test-mode': 'timeout', 'registry-call-caller': coordinatorHeader },
    body: '',
  })
  assert.equal(coordTimeout.status, 503)
  assert.equal(coordTimeout.headers['retry-after'], '1')
  assert.equal(coordTimeout.headers['content-encoding'], undefined)
  assert.equal(JSON.parse(coordTimeout.body.toString('utf8')).code, 'function.timeout')

  // The slot was released after each timeout.
  const followUp = await rawRequest(host.functionsOrigin, { headers: { 'x-test-mode': 'ok' }, body: '' })
  assert.equal(followUp.status, 200)
  assert.deepEqual(outcomes.map(outcome => outcome.status), [504, 503, 200])
})

test('slots_are_held_until_the_answer_body_ends', async t => {
  const manifest = manifestFor(['register-business'])
  manifest.functions[0].concurrency = { perCaller: 1, total: 1 }
  const callId = 'f'.repeat(32)
  const module = functionModule(`request => request.method === 'GET'
    ? new Response(globalThis.referenceAnswerBody, {
        headers: { 'content-encoding': 'gzip', 'registry-call-id': '${callId}' },
      })
    : new Response('ok')`)
  const { host } = await start(t, await fixture(t, { manifest, module }))
  const large = gzipSync(deterministicBytes(4 * 1024 * 1024, 0x3030_0014))
  assert.ok(large.length > 4 * 1024 * 1024)
  for (const [bytes, disconnect] of [[gzipSync('held'), false], [large, true]]) {
    await withOpenAnswer(host, bytes, async answer => {
      assert.equal(answer.statusCode, 200)
      assert.equal(answer.headers['content-encoding'], 'gzip')
      assert.equal(answer.headers['registry-call-id'], callId)
      const refused = await rawRequest(host.functionsOrigin)
      assert.equal(refused.status, 503)
      assert.equal(refused.headers['retry-after'], '1')
      if (disconnect) answer.destroy()
    })
    assert.equal((await rawRequest(host.functionsOrigin)).status, 200)
  }
})

// A function's answer stream may take forever to stop. The host answers without waiting for it,
// and reports a stream that fails to stop apart from the answer.
test('a page gets a redirect as the function gave it, and 500 at once for an oversized problem whose stream never stops', { timeout: 60_000 }, async t => {
  const faults = []
  t.mock.method(console, 'error', line => faults.push(line))
  const module = functionModule(`async request => {
      const kind = await request.text()
      if (kind === 'redirect') return new Response(null, { status: 302, headers: { location: '/elsewhere' } })
      let sent = false
      return new Response(new ReadableStream({
        pull(controller) {
          if (sent) return new Promise(() => {})
          sent = true
          controller.enqueue(new Uint8Array(4 * 1024 * 1024 + 1))
        },
        cancel() {
          globalThis.referenceCancelled?.push(kind)
          if (kind === 'failing') throw new Error('synthetic cancel failure')
          return new Promise(() => {})
        },
      }), { status: 500, headers: { 'content-type': 'application/problem+json' } })
    }`)
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  globalThis.referenceCancelled = []
  t.after(() => { delete globalThis.referenceCancelled })
  const redirect = await post(host.functionsOrigin, { body: 'redirect' })
  assert.equal(redirect.status, 302)
  assert.equal(redirect.headers.get('location'), '/elsewhere')
  for (const kind of ['oversized', 'failing']) {
    await assertProblem(await post(host.functionsOrigin, { body: kind }), 500, 'function.failed', kind)
  }
  // The host stopped both streams.
  assert.deepEqual(globalThis.referenceCancelled, ['oversized', 'failing'])
  assert.deepEqual(outcomes.map(outcome => outcome.status), [302, 500, 500])
  assert.deepEqual(faults, ['The reference host could not stop a function answer.'])
})

// A stream that hands out chunks at once resolves each read as a microtask. The host yields to
// the event loop as it reads, so it serves other calls while a function
// streams endless empty or one-byte chunks. The binding, not the host, ends such an answer at
// its deadline; here the test ends it.
test('the host serves other calls while a function answer streams endless empty or one-byte chunks', { timeout: 20_000 }, async t => {
  const module = functionModule(`async request => {
      const kind = await request.text()
      if (kind !== 'empty' && kind !== 'bytes') return new Response('served')
      return new Response(new ReadableStream({ pull(controller) {
        if (globalThis.referenceStop) controller.close()
        else controller.enqueue(new Uint8Array(kind === 'bytes' ? 1 : 0))
      } }))
    }`)
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  t.after(() => { delete globalThis.referenceStop })
  for (const kind of ['empty', 'bytes']) {
    globalThis.referenceStop = false
    let settled = false
    const streaming = rawRequest(host.functionsOrigin, { body: kind }).finally(() => { settled = true })
    try {
      const answer = await post(host.functionsOrigin, { body: 'other' })
      assert.equal(await answer.text(), 'served', kind)
      assert.equal(settled, false, kind)
    } finally {
      globalThis.referenceStop = true
      assert.equal((await streaming).status, 200, kind)
    }
  }
  assert.equal(outcomes.length, 4)
})

test('the pinned export bundle serves register-business through its own default export', async t => {
  const bundle = fileURLToPath(new URL('./bundle', import.meta.url))
  const { host } = await start(t, bundle)
  const response = await post(host.functionsOrigin)
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { caller: true })
})

test('the host serves only declared function paths', async t => {
  const { host, outcomes } = await start(t, await fixture(t))
  const paths = ['/functions/register-business', '/api/functions/register-businesses', '/api/functions/unknown', '/api/functions/']
  for (const path of paths) {
    const response = await post(host.functionsOrigin, { path })
    assert.equal(response.status, 404, path)
    assert.equal(await response.text(), 'Not Found')
  }
  assert.equal(globalThis.referenceCalls.length, 0)
  // A path the bundle does not declare is a request value, so the outcome does not repeat it.
  assert.deepEqual(outcomes, Array(4).fill({ function: null, caller: 'page', status: 404 }))
})

// The status an answer carries, or how the connection ended without one.
function send(origin, method, path = route) {
  return new Promise((resolve, reject) => {
    const sent = httpRequest(origin + path, { method }, response => {
      response.resume()
      response.on('end', () => resolve(response.statusCode))
    })
    sent.on('error', error => error.code === 'ECONNRESET' ? resolve('reset') : reject(error))
    sent.end()
  })
}

// A Fetch Request cannot carry CONNECT, TRACE or TRACK. Node's server closes a CONNECT
// connection and refuses TRACK itself, so of the three only TRACE reaches the host.
test('the host answers a method a Fetch Request cannot carry with 405 and one outcome, and runs no function', async t => {
  const { host, outcomes } = await start(t, await fixture(t))
  assert.equal(await send(host.functionsOrigin, 'TRACE'), 405)
  assert.equal(await send(host.functionsOrigin, 'CONNECT'), 'reset')
  assert.equal(await send(host.functionsOrigin, 'TRACK'), 400)
  assert.equal(globalThis.referenceCalls.length, 0)
  assert.deepEqual(outcomes, [{ function: 'register-business', caller: 'page', status: 405 }])
})

test('a failing function answers 500 function.failed, and no log line holds its error text', async t => {
  const lines = []
  t.mock.method(console, 'log', line => lines.push(line))
  t.mock.method(console, 'error', line => lines.push(line))
  const root = await fixture(t)
  globalThis.referenceCalls = []
  const host = await startHost(root, await bundleDigest(root), { functionsPort: 0, pagesPort: 0, ...required })
  t.after(host.close)
  const response = await post(host.functionsOrigin, { body: 'fail' })
  assert.equal(response.status, 500)
  assert.equal(response.headers.get('content-type'), 'application/problem+json')
  const text = await response.text()
  assert.doesNotMatch(text, /synthetic|fail:|Bearer/u)
  assert.equal(JSON.parse(text).code, 'function.failed')
  assert.deepEqual(lines.map(line => JSON.parse(line)), [{ function: 'register-business', caller: 'page', status: 500 }])
})

// Response.error() is a Response whose status, 0, no HTTP answer carries.
test('a function answering Response.error() gets 500 function.failed and the outcome says so', async t => {
  const faults = []
  t.mock.method(console, 'error', line => faults.push(line))
  const module = functionModule('() => Response.error()')
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  for (const platform of [{}, { 'registry-call-caller': coordinatorHeader }]) {
    await assertProblem(await post(host.functionsOrigin, { platform }), 500, 'function.failed')
  }
  assert.deepEqual(outcomes, [
    { function: 'register-business', caller: 'page', status: 500 },
    { function: 'register-business', caller: 'coordinator', status: 500 },
  ])
  assert.deepEqual(faults, [])
})

test('a page function redirect whose body fails answers 500 function.failed', async t => {
  const faults = []
  t.mock.method(console, 'error', line => faults.push(line))
  const module = functionModule(`() => new Response(
    new ReadableStream({ start(controller) { controller.error(new Error('synthetic body failure')) } }),
    { status: 302, headers: { location: '/elsewhere' } },
  )`)
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  await assertProblem(await post(host.functionsOrigin), 500, 'function.failed')
  assert.deepEqual(outcomes, [{ function: 'register-business', caller: 'page', status: 500 }])
  // A stream that failed has stopped already, so the host reports nothing apart, and never the
  // error's text.
  assert.deepEqual(faults, [])
})

test('a failing outcome hook on the host leaves its own answer unchanged', async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const root = await fixture(t)
  const host = await startHost(root, await bundleDigest(root), {
    functionsPort: 0, pagesPort: 0, ...required, report: () => { throw new Error('synthetic hook failure') },
  })
  t.after(host.close)
  assert.equal((await post(host.functionsOrigin, { path: '/functions/other' })).status, 404)
  assert.equal(await send(host.functionsOrigin, 'TRACE'), 405)
  assert.equal((await post(host.functionsOrigin)).status, 200)
  assert.deepEqual(logged.mock.calls.map(call => call.arguments), [
    ['The function outcome hook failed.'], ['The function outcome hook failed.'], ['The function outcome hook failed.'],
  ])
})

test('the outcome log carries no submitted value and no credential', async t => {
  const lines = []
  t.mock.method(console, 'log', line => lines.push(line))
  t.mock.method(console, 'error', line => lines.push(line))
  const root = await fixture(t)
  const host = await startHost(root, await bundleDigest(root), {
    functionsPort: 0, pagesPort: 0, ...required,
  })
  t.after(host.close)
  await post(host.functionsOrigin)
  await post(host.functionsOrigin, { authorization: null })
  await post(host.functionsOrigin, { authorization: null, platform: { 'registry-call-caller': coordinatorHeader } })
  assert.deepEqual(lines.map(line => JSON.parse(line)), [
    { function: 'register-business', caller: 'page', status: 200 },
    { function: 'register-business', caller: 'page', status: 200 },
    { function: 'register-business', caller: 'coordinator', status: 200 },
  ])
  for (const value of ['synthetic.caller.token', coordinatorHeader, 'Harbour', 'BR-2026-001']) {
    assert.ok(!lines.join('\n').includes(value), value)
  }
})

// A function that answers with the request it was handed and every header on it.
const requestModule = functionModule(`request => Response.json({
    native: Object.getPrototypeOf(request) === Request.prototype,
    runtime: 'runtime' in request,
    headers: Object.fromEntries(request.headers),
  })`)

const sentCallId = '0af7651916cd43dd8448eb211c80319c'
const callHeaders = {
  'registry-call-pass': 'rsp1_abcdefgh_' + 'A'.repeat(43),
  'registry-call-id': sentCallId,
  'registry-call-timeout': '9500',
  traceparent: `00-${sentCallId}-b7ad6b7169203331-01`,
  tracestate: 'vendor=synthetic',
}

test('the page listener hands a function every header as it was sent', async t => {
  const { host } = await start(t, await fixture(t, { module: requestModule }))
  const headers = {
    authorization: 'Bearer synthetic.caller.token', cookie: 'session=browser', 'proxy-authorization': 'Basic c3ludGhldGlj',
    'x-trace': 'one', 'x-forwarded-for': '203.0.113.7', origin: 'https://apply.example', ...callHeaders,
  }
  const page = await (await fetch(host.functionsOrigin + route, { method: 'POST', body: '{}', headers })).json()
  assert.equal(page.native, true)
  assert.equal(page.runtime, false)
  for (const [name, value] of Object.entries(headers)) {
    // The host forwards the budget left after the time it already spent, so it may be lower.
    if (name === 'registry-call-timeout') {
      const left = Number(page.headers[name])
      assert.ok(Number.isInteger(left) && left > Number(value) - 1000 && left <= Number(value), name)
    } else {
      assert.equal(page.headers[name], value, name)
    }
  }
})

test('the manifest is one JSON object of at most 1 MiB, as export-preview writes it', async t => {
  for (const manifest of ['null', '[]', '"manifest"', '{']) {
    await assert.rejects(bundleDigest(await fixture(t, { manifest })), /Use a preview bundle from rstack dev export-preview\./, manifest)
  }
  const valid = JSON.stringify(manifestFor(['register-business']))
  const full = valid + ' '.repeat(1024 * 1024 - valid.length)
  assert.match(await bundleDigest(await fixture(t, { manifest: full })), /^[0-9a-f]{64}$/u)
  await assert.rejects(bundleDigest(await fixture(t, { manifest: full + ' ' })), /The preview manifest exceeds 1 MiB\./)
})

test('the manifest refuses malformed compiled stream limits', async t => {
  const valid = { idleSeconds: 30, maximumSeconds: 60, productCalls: false }
  for (const [name, stream] of [
    ['null', null], ['array', []], ['boolean', false], ['empty', {}],
    ['missing idleSeconds', { maximumSeconds: 60, productCalls: false }],
    ['missing maximumSeconds', { idleSeconds: 30, productCalls: false }],
    ['missing productCalls', { idleSeconds: 30, maximumSeconds: 60 }],
    ['unknown member', { ...valid, maxSeconds: 60 }],
    ['abbreviated maximumSeconds', { idleSeconds: 30, maxSeconds: 60, productCalls: false }],
    ['zero idle', { ...valid, idleSeconds: 0 }],
    ['excessive idle', { ...valid, idleSeconds: 901 }],
    ['fractional idle', { ...valid, idleSeconds: 1.5 }],
    ['string idle', { ...valid, idleSeconds: '30' }],
    ['maximum below timeout', { ...valid, maximumSeconds: 9 }],
    ['excessive maximum', { ...valid, maximumSeconds: 901 }],
    ['fractional maximum', { ...valid, maximumSeconds: 10.5 }],
    ['string maximum', { ...valid, maximumSeconds: '60' }],
    ['non-boolean productCalls', { ...valid, productCalls: 0 }],
    ['string productCalls', { ...valid, productCalls: 'true' }],
  ]) {
    const manifest = manifestFor(['register-business'])
    manifest.functions[0].stream = stream
    const root = await fixture(t, { manifest })
    await assert.rejects(bundleDigest(root), /Use a preview bundle from rstack dev export-preview\./, name)
  }
})

test('the manifest declares distinct, well-formed functions with limits in range, a declaration digest and a service id', async t => {
  const valid = manifestFor(['register-business', 'check-business'])
  const item = manifest => manifest.functions[0]
  for (const [name, change] of [
    ['no preview', manifest => { delete manifest.preview }],
    ['functions not a list', manifest => { manifest.functions = { 'register-business': item(manifest) } }],
    ['item not an object', manifest => { manifest.functions[0] = 'register-business' }],
    ['uppercase id', manifest => { Object.assign(item(manifest), { id: 'Register', entry: 'functions/Register.mjs' }) }],
    ['duplicate id', manifest => { manifest.functions.push(structuredClone(item(manifest))) }],
    ['entry of another id', manifest => { item(manifest).entry = 'functions/check-business.mjs' }],
    ['entry outside functions', manifest => { item(manifest).entry = 'register-business.mjs' }],
    ['entry not .mjs', manifest => { item(manifest).entry = 'functions/register-business.js' }],
    ['no entry', manifest => { delete item(manifest).entry }],
    ['secrets not a list', manifest => { item(manifest).secrets = 'notice-key' }],
    ['uppercase secret', manifest => { item(manifest).secrets = ['Notice-Key'] }],
    ['secret path', manifest => { item(manifest).secrets = ['../notice-key'] }],
    ['empty secret', manifest => { item(manifest).secrets = [''] }],
    ['duplicate secret', manifest => { item(manifest).secrets = ['notice-key', 'notice-key'] }],
    ['timeout 0', manifest => { item(manifest).timeoutSeconds = 0 }],
    ['timeout 901', manifest => { item(manifest).timeoutSeconds = 901 }],
    ['fractional timeout', manifest => { item(manifest).timeoutSeconds = 1.5 }],
    ['no timeout', manifest => { delete item(manifest).timeoutSeconds }],
    ['body 0', manifest => { item(manifest).bodyBytes = 0 }],
    ['body past 8 MiB', manifest => { item(manifest).bodyBytes = 8 * 1024 * 1024 + 1 }],
    ['body as text', manifest => { item(manifest).bodyBytes = '65536' }],
    ['no concurrency', manifest => { delete item(manifest).concurrency }],
    ['perCaller 0', manifest => { item(manifest).concurrency.perCaller = 0 }],
    ['perCaller 65', manifest => { item(manifest).concurrency = { perCaller: 65, total: 256 } }],
    ['total 0', manifest => { item(manifest).concurrency.total = 0 }],
    ['total 257', manifest => { item(manifest).concurrency.total = 257 }],
    ['perCaller past total', manifest => { item(manifest).concurrency = { perCaller: 8, total: 4 } }],
    ['no declaration digest', manifest => { delete manifest.declarationDigest }],
    ['short declaration digest', manifest => { manifest.declarationDigest = 'd'.repeat(63) }],
    ['uppercase declaration digest', manifest => { manifest.declarationDigest = 'D'.repeat(64) }],
    ['declaration digest not text', manifest => { manifest.declarationDigest = 1 }],
    ['no service id', manifest => { delete manifest.serviceId }],
    ['uppercase service id', manifest => { manifest.serviceId = 'Business-registration' }],
    ['service id path', manifest => { manifest.serviceId = '../business-registration' }],
    ['service id too long', manifest => { manifest.serviceId = 'b'.repeat(65) }],
    ['absolute output', manifest => { manifest.staticOutput = '/project/web/dist' }],
    ['empty output', manifest => { manifest.staticOutput = '' }],
    ['parent segment', manifest => { manifest.staticOutput = 'project/../project/web/dist' }],
    ['current segment', manifest => { manifest.staticOutput = 'project/./web/dist' }],
  ]) {
    const manifest = structuredClone(valid)
    change(manifest)
    const root = await fixture(t, { manifest })
    await assert.rejects(bundleDigest(root), /Use a preview bundle from rstack dev export-preview\./, name)
  }
  // Each limit at its edge, and declared secrets, are well formed.
  for (const [name, change] of [
    ['lowest limits', manifest => {
      Object.assign(item(manifest), { timeoutSeconds: 1, bodyBytes: 1, concurrency: { perCaller: 1, total: 1 } })
    }],
    ['highest limits', manifest => {
      Object.assign(item(manifest), { timeoutSeconds: 900, bodyBytes: 8 * 1024 * 1024, concurrency: { perCaller: 64, total: 256 } })
    }],
    ['secrets', manifest => { item(manifest).secrets = ['notice-key', 'a'.repeat(63)] }],
  ]) {
    const manifest = structuredClone(valid)
    change(manifest)
    assert.match(await bundleDigest(await fixture(t, { manifest })), /^[0-9a-f]{64}$/u, name)
  }
  const many = Array.from({ length: 65 }, (_, index) => 'function-' + index)
  await assert.rejects(bundleDigest(await fixture(t, { manifest: manifestFor(many) })), /export-preview/, 'over 64')
  assert.match(await bundleDigest(await fixture(t, { manifest: manifestFor(many.slice(1)) })), /^[0-9a-f]{64}$/u)
})

test('the host serves only the page assets', async t => {
  const { host } = await start(t, await fixture(t))
  const page = await fetch(host.pagesOrigin)
  assert.equal((await page.text()), 'index.html')
  assert.equal(page.headers.get('content-type'), 'text/html; charset=utf-8')
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(
    page.headers.get('content-security-policy'),
    "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
  )
  assert.equal((await fetch(host.pagesOrigin + '/app.js', { method: 'HEAD' })).status, 200)
  assert.equal((await fetch(host.pagesOrigin + '/app.js', { method: 'POST' })).status, 405)
  for (const path of ['/manifest.json', '/functions/register-business.mjs', '/project/web/dist/index.html']) {
    assert.equal((await fetch(host.pagesOrigin + path)).status, 404)
  }
})

test('the host serves the preview page and the static files rstack dev serves', async t => {
  // medical-renewal's exported page layout: its page is /check.html, with no index.html.
  const fonts = [['.woff', 'font/woff'], ['.woff2', 'font/woff2'], ['.ttf', 'font/ttf'], ['.otf', 'font/otf']]
    .map(([extension, type]) => ['/assets/main' + extension, type])
  const pages = ['check.html', 'confirmation.html', 'service.css', 'app.js', 'assets/govbb.css',
    'assets/LICENSE-XStack', 'notes.txt', 'module.wasm', ...fonts.map(([path]) => path.slice(1))]
  const manifest = manifestFor(['renew'], '/check.html')
  const { host } = await start(t, await fixture(t, { manifest, pages }))
  const page = await fetch(host.pagesOrigin)
  assert.equal(await page.text(), 'check.html')
  assert.equal(page.headers.get('content-type'), 'text/html; charset=utf-8')
  for (const [path, type] of [
    ['/check.html', 'text/html; charset=utf-8'], ['/confirmation.html', 'text/html; charset=utf-8'],
    ['/assets/govbb.css', 'text/css; charset=utf-8'], ['/app.js', 'text/javascript; charset=utf-8'], ...fonts,
  ]) {
    const response = await fetch(host.pagesOrigin + path)
    assert.equal(response.status, 200, path)
    assert.equal(response.headers.get('content-type'), type, path)
    assert.equal(await response.text(), path.slice(1), path)
  }
  // rstack dev serves only files of a known type, so neither does the host.
  for (const path of ['/index.html', '/assets/LICENSE-XStack', '/notes.txt', '/module.wasm', '/assets', '/assets/']) {
    assert.equal((await fetch(host.pagesOrigin + path)).status, 404, path)
  }
})

test('the preview page is a local HTML file the bundle holds', async t => {
  for (const page of ['check.html', '/../check.html', '/check.htm', '/.check.html', null]) {
    const root = await fixture(t, { manifest: manifestFor(['renew'], page), pages: ['check.html'] })
    await assert.rejects(bundleDigest(root), /Use a preview bundle from rstack dev export-preview\./, String(page))
  }
  const root = await fixture(t, { manifest: manifestFor(['renew'], '/missing.html'), pages: ['check.html'] })
  await assert.rejects(bundleDigest(root), { code: 'ENOENT' })
  // A page the bundle holds under a path segment longer than the host serves, which would
  // answer 404 at /. The rstack dev gateway refuses to start without its page too.
  const long = 'a'.repeat(129) + '.html'
  const unserved = await fixture(t, { manifest: manifestFor(['renew'], '/' + long), pages: [long] })
  await assert.rejects(bundleDigest(unserved), /The preview page is a file the host does not serve\./)
})

test('refuses changed bundles before importing function code', async t => {
  const root = await fixture(t)
  const expected = await bundleDigest(root)
  await writeFile(join(root, 'functions/register-business.mjs'), 'throw new Error("never import this")')
  await assert.rejects(startHost(root, expected, required), /bundle digest differs/)
})

test('verifies the existing export fixture under its original digest', async () => {
  // crates/registry-rstack-dev/src/preview_export.rs pins the same value for this fixture.
  const fixture = fileURLToPath(new URL('./bundle', import.meta.url))
  assert.equal(await bundleDigest(fixture), '1a3c16d6fdb0a5e0a6be792168d651fd1fa2239785974e7ea7aea93fa7895f22')
})

test('covers every file in the bundle, not only the files the host serves', async t => {
  const root = await fixture(t)
  const path = join(root, 'project/web/dist/extra.txt')
  const bytes = Buffer.alloc(256 * 1024 + 1, 0x61)
  await writeFile(path, bytes)
  const expected = await bundleDigest(root)
  bytes[bytes.length - 1] = 0x62
  await writeFile(path, bytes)
  assert.notEqual(await bundleDigest(root), expected)
})

test('serves the page bytes verified at startup after the file changes', async t => {
  const root = await fixture(t)
  const expected = await bundleDigest(root)
  const host = await startHost(root, expected, { functionsPort: 0, pagesPort: 0, ...required })
  t.after(() => host.close())
  await writeFile(join(root, 'project/web/dist/index.html'), 'replacement')
  assert.equal(await (await fetch(host.pagesOrigin)).text(), 'index.html')
})

test('runs the function bytes verified at startup after the file changes', async t => {
  const root = await fixture(t)
  const { host } = await start(t, root)
  await writeFile(join(root, 'functions/register-business.mjs'), functionModule('() => new Response("replaced")')('register-business'))
  assert.deepEqual(await (await post(host.functionsOrigin)).json(), { received: submission })
})

test('each function loads under its own file in the bundle, as rstack dev loads it', async t => {
  const module = functionModule('() => Response.json({ path: fileURLToPath(import.meta.url), calls: ++calls })', `
    import { fileURLToPath } from 'node:url'
    let calls = 0
  `)
  // Two functions with the same handler are two modules, with their own state.
  const root = await fixture(t, { module, manifest: manifestFor(['first', 'second']) })
  const { host } = await start(t, root)
  const call = async name => (await post(host.functionsOrigin, { path: '/api/functions/' + name })).json()
  const functions = join(await realpath(root), 'functions')
  assert.deepEqual(await call('first'), { path: join(functions, 'first.mjs'), calls: 1 })
  assert.deepEqual(await call('first'), { path: join(functions, 'first.mjs'), calls: 2 })
  assert.deepEqual(await call('second'), { path: join(functions, 'second.mjs'), calls: 1 })
})

test('a function imports no other bundle file, at start or during a call', async t => {
  const helper = 'export const loaded = true\n'
  const atStart = await fixture(t, { module: functionModule("() => new Response('')", "import './helper.mjs'") })
  await writeFile(join(atStart, 'functions', 'helper.mjs'), helper)
  await assert.rejects(
    startHost(atStart, await bundleDigest(atStart), { functionsPort: 0, pagesPort: 0, ...required }),
    /A function imports a module other than a Node builtin\./,
  )
  const duringCall = await fixture(t, {
    module: functionModule("async () => Response.json(await import('./helper.mjs'))"),
  })
  await writeFile(join(duringCall, 'functions', 'helper.mjs'), helper)
  const { host, outcomes } = await start(t, duringCall)
  assert.equal((await post(host.functionsOrigin)).status, 500)
  assert.deepEqual(outcomes, [{ function: 'register-business', caller: 'page', status: 500 }])
})

// The process keeps every module it imported. Each host loads its functions under a module
// identity of its own, so nothing imported earlier from the same file stands in for its bytes.
test('a host runs the bytes it checked, whatever the process imported from the same file', async t => {
  const version = tag => functionModule(`() => new Response('${tag}')`)
  const entry = 'functions/register-business.mjs'
  // The entry, imported before any host starts.
  const imported = await fixture(t, { module: version('imported') })
  await import(pathToFileURL(join(await realpath(imported), entry)).href)
  await writeFile(join(imported, entry), version('checked')('register-business'))
  const { host } = await start(t, imported)
  assert.equal(await (await post(host.functionsOrigin)).text(), 'checked')
  // Two hosts serving bundles at the same path, each with its own bytes.
  const shared = await fixture(t, { module: version('first') })
  const first = await start(t, shared)
  await writeFile(join(shared, entry), version('second')('register-business'))
  const second = await start(t, shared)
  assert.equal(await (await post(first.host.functionsOrigin)).text(), 'first')
  assert.equal(await (await post(second.host.functionsOrigin)).text(), 'second')
})

// Node resolves a link to its target before loading. A function's import is refused before
// Node resolves it, so a link in the bundle never leads it outside.
test('a link swapped into the bundle after start never loads', async t => {
  const outside = await mkdtemp(join(tmpdir(), 'reference-host-outside-'))
  t.after(() => rm(outside, { recursive: true }))
  await writeFile(join(outside, 'helper.mjs'), 'globalThis.referenceOutside = true\nexport const loaded = true\n')
  for (const [link, target, specifier] of [
    ['helper.mjs', join(outside, 'helper.mjs'), './helper.mjs'],
    ['lib', outside, './lib/helper.mjs'],
  ]) {
    const root = await fixture(t, {
      module: functionModule(`async () => Response.json(await import('${specifier}'))`),
    })
    const { host, outcomes } = await start(t, root)
    await symlink(target, join(root, 'functions', link))
    delete globalThis.referenceOutside
    assert.equal((await post(host.functionsOrigin)).status, 500, link)
    assert.equal(globalThis.referenceOutside, undefined, link)
    assert.deepEqual(outcomes, [{ function: 'register-business', caller: 'page', status: 500 }], link)
  }
})

// A function's build bundles everything but Node's builtins into it, so a function imports
// nothing else. Node opens a native addon without a load step, and a case-insensitive file
// system opens a bundle file named in other letter case.
test('a function imports only Node builtins, however it names a bundle file', async t => {
  const root = await realpath(await fixture(t))
  const outside = await mkdtemp(join(tmpdir(), 'reference-host-outside-'))
  t.after(() => rm(outside, { recursive: true }))
  // The bundle directory named in upper case: the same directory on a case-insensitive file system.
  const variant = join(dirname(root), basename(root).toUpperCase())
  const module = functionModule('async request => Response.json(await attempt(loads[await request.text()]))', `
    import { createRequire } from 'node:module'
    const attempt = async load => {
      try { await load(); return 'loaded' } catch (error) { return error.message }
    }
    const loads = {
      addon: () => createRequire(import.meta.url)('./addon.node'),
      variant: () => import(${JSON.stringify(pathToFileURL(join(variant, 'functions/helper.mjs')).href)}),
      data: () => import('data:text/javascript,globalThis.referenceOutside=true'),
      outside: () => createRequire(${JSON.stringify(pathToFileURL(join(outside, 'parent.js')).href)})(${JSON.stringify(join(variant, 'functions/addon.node'))}),
      builtin: async () => { await import('node:path'); createRequire(import.meta.url)('node:os') },
    }
  `)
  await writeFile(join(root, 'functions/register-business.mjs'), module('register-business'))
  await writeFile(join(root, 'functions/addon.node'), 'not a native addon')
  await writeFile(join(root, 'functions/helper.mjs'), 'globalThis.referenceOutside = true\n')
  const { host } = await start(t, root)
  const refused = 'A function imports a module other than a Node builtin.'
  const call = async body => (await post(host.functionsOrigin, { body })).json()
  delete globalThis.referenceOutside
  assert.equal(await call('addon'), refused)
  assert.equal(await call('variant'), refused)
  assert.equal(await call('data'), refused)
  assert.equal(globalThis.referenceOutside, undefined)
  // A parent outside the bundle: the file it resolves to is compared after links and letter case.
  const caseInsensitive = existsSync(join(variant, 'functions/addon.node'))
  assert.match(await call('outside'), caseInsensitive ? /^A function imports a bundle file the host did not check\.$/u : /Cannot find module/u)
  assert.equal(await call('builtin'), 'loaded')
})

// A function that loads what the request names through a CommonJS loader whose parent lies
// outside the bundle, and answers with the loader's error text.
const outsideLoaderModule = parent => functionModule(`async request => {
      try {
        load(await request.text())
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }`, `
    import { createRequire } from 'node:module'
    const load = createRequire(${JSON.stringify(pathToFileURL(parent).href)})
  `)

// A CommonJS loader whose parent lies outside the bundle, given a bundle file by its own path
// or through a link outside the bundle that points to it. Unlike the letter-case check above,
// this holds on every file system.
test('a loader with a parent outside the bundle cannot load a bundle file, named or linked', async t => {
  const root = await realpath(await fixture(t))
  const outside = await realpath(await mkdtemp(join(tmpdir(), 'reference-host-outside-')))
  t.after(() => rm(outside, { recursive: true }))
  await writeFile(join(root, 'functions/helper.cjs'), 'globalThis.referenceOutside = true\n')
  await writeFile(join(root, 'functions/addon.node'), 'not a native addon')
  await symlink(join(root, 'functions/helper.cjs'), join(outside, 'helper.cjs'))
  await symlink(join(root, 'functions/addon.node'), join(outside, 'addon.node'))
  await writeFile(join(root, 'functions/register-business.mjs'), outsideLoaderModule(join(outside, 'parent.cjs'))('register-business'))
  const { host } = await start(t, root)
  const call = async body => (await post(host.functionsOrigin, { body })).json()
  delete globalThis.referenceOutside
  for (const path of [
    join(root, 'functions/helper.cjs'), join(root, 'functions/addon.node'),
    join(outside, 'helper.cjs'), join(outside, 'addon.node'),
  ]) {
    assert.equal(await call(path), 'A function imports a bundle file the host did not check.', path)
  }
  assert.equal(globalThis.referenceOutside, undefined)
})

// A function names another's entry URL with its own query, itself or through a loader whose
// parent lies outside the bundle.
test('a function imports no other function, even by that function\'s file with its own entry query', async t => {
  const outside = await mkdtemp(join(tmpdir(), 'reference-host-outside-'))
  t.after(() => rm(outside, { recursive: true }))
  const module = functionModule(`async request => {
      const other = import.meta.url.replace('/first.mjs?', '/second.mjs?')
      try {
        await loaders[await request.text()](other)
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }`, `
    import { createRequire } from 'node:module'
    const loaders = {
      import: url => import(url),
      require: createRequire(${JSON.stringify(pathToFileURL(join(outside, 'parent.cjs')).href)}),
    }
  `)
  const { host } = await start(t, await fixture(t, { module, manifest: manifestFor(['first', 'second']) }))
  const call = async body => (await post(host.functionsOrigin, { path: '/api/functions/first', body })).json()
  assert.equal(await call('import'), 'A function imports a module other than a Node builtin.')
  assert.equal(await call('require'), 'A function imports a bundle file the host did not check.')
})

// The host imports each entry for itself, so a loader made from the host's own URL is the one
// parent the entry shortcut admits. Each entry has an identity of its own, so a function cannot
// derive another's entry URL from its own.
test('a function cannot derive another function\'s entry URL through a loader on the host', async t => {
  const hostUrl = new URL('../host.mjs', import.meta.url).href
  const module = functionModule(`async () => {
      try {
        createRequire(${JSON.stringify(hostUrl)})(import.meta.url.replace('/first.mjs?', '/second.mjs?'))
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }`, "import { createRequire } from 'node:module'")
  const { host } = await start(t, await fixture(t, { module, manifest: manifestFor(['first', 'second']) }))
  const answer = await post(host.functionsOrigin, { path: '/api/functions/first' })
  assert.equal(await answer.json(), 'A function imports a bundle file the host did not check.')
})

// A CommonJS loader takes any parent its caller names. A request that names a bundle file is
// refused before Node resolves it, so a link swapped into the bundle leads nowhere.
test('a loader with a parent outside the bundle cannot reach code through a bundle path', async t => {
  const root = await realpath(await fixture(t))
  const outside = await mkdtemp(join(tmpdir(), 'reference-host-outside-'))
  t.after(() => rm(outside, { recursive: true }))
  await writeFile(join(outside, 'helper.cjs'), 'globalThis.referenceOutside = true\n')
  const variant = join(dirname(root), basename(root).toUpperCase())
  await writeFile(join(root, 'functions/register-business.mjs'), outsideLoaderModule(join(outside, 'parent.cjs'))('register-business'))
  const { host } = await start(t, root)
  await symlink(join(outside, 'helper.cjs'), join(root, 'functions/helper.cjs'))
  const call = async body => (await post(host.functionsOrigin, { body })).json()
  const refused = 'A function imports a bundle file the host did not check.'
  delete globalThis.referenceOutside
  assert.equal(await call(join(root, 'functions/helper.cjs')), refused)
  // The bundle named in other letter case: the same files on a case-insensitive file system.
  const caseInsensitive = existsSync(join(variant, 'functions'))
  assert.match(await call(join(variant, 'functions/helper.cjs')),
    caseInsensitive ? /^A function imports a bundle file the host did not check\.$/u : /Cannot find module/u)
  assert.equal(globalThis.referenceOutside, undefined)
})

// A URL parser reads the scheme in any letter case, drops leading control characters and
// spaces, and drops a tab or newline anywhere. An import from a module outside the bundle that
// names a bundle file in any of those spellings is refused before Node resolves it.
test('an import with a parent outside the bundle cannot reach code through a bundle file URL in any spelling', async t => {
  const root = await realpath(await fixture(t))
  const outside = await mkdtemp(join(tmpdir(), 'reference-host-outside-'))
  t.after(() => rm(outside, { recursive: true }))
  await writeFile(join(outside, 'helper.mjs'), 'globalThis.referenceOutside = true\n')
  // A module a function could write outside the bundle and load: it imports what it is given.
  await writeFile(join(outside, 'loader.cjs'), 'module.exports = specifier => import(specifier)\n')
  const module = functionModule(`async request => {
      try {
        await load(await request.text())
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }`, `
    import { createRequire } from 'node:module'
    const load = createRequire(${JSON.stringify(pathToFileURL(join(outside, 'parent.cjs')).href)})('./loader.cjs')
  `)
  await writeFile(join(root, 'functions/register-business.mjs'), module('register-business'))
  const { host } = await start(t, root)
  await symlink(join(outside, 'helper.mjs'), join(root, 'functions/helper.mjs'))
  const url = pathToFileURL(join(root, 'functions/helper.mjs')).href
  const call = async body => (await post(host.functionsOrigin, { body })).json()
  for (const specifier of [
    url.replace('file:', 'FILE:'), ' ' + url, '\t' + url, url.replace('file:', 'f\tile:'), url.replace('file:', 'fi\nle:'),
  ]) {
    delete globalThis.referenceOutside
    assert.equal(await call(specifier), 'A function imports a bundle file the host did not check.', JSON.stringify(specifier))
    assert.equal(globalThis.referenceOutside, undefined, JSON.stringify(specifier))
  }
  // A file URL with a host or an encoded slash names no local file, and Node refuses it itself.
  assert.match(await call(url.replace('file://', 'file://elsewhere')), /^File URL host must be/u)
  assert.match(await call(url.replace('/functions/', '/functions%2F')), /must not include encoded "\/" or "\\" characters/u)
  assert.equal(globalThis.referenceOutside, undefined)
})

// A bare package name names no file, so only the file Node resolves it to shows that it leads
// into the bundle. Node opens a native addon without a load step, so the refusal after
// resolution is the one that stops it.
test('a loader with a parent outside the bundle cannot reach a bundle file through a package name', async t => {
  const root = await realpath(await fixture(t))
  const outside = await realpath(await mkdtemp(join(tmpdir(), 'reference-host-outside-')))
  t.after(() => rm(outside, { recursive: true }))
  await writeFile(join(root, 'functions/addon.node'), 'not a native addon')
  await mkdir(join(outside, 'node_modules'))
  await symlink(join(root, 'functions/addon.node'), join(outside, 'node_modules/reference-helper.node'))
  const module = functionModule(`async () => {
      try {
        load('reference-helper')
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }`, `
    import { createRequire } from 'node:module'
    const load = createRequire(${JSON.stringify(pathToFileURL(join(outside, 'parent.cjs')).href)})
  `)
  await writeFile(join(root, 'functions/register-business.mjs'), module('register-business'))
  const { host } = await start(t, root)
  assert.equal(await (await post(host.functionsOrigin)).json(), 'A function imports a bundle file the host did not check.')
})

// Any code in the process can register module hooks, and a hook registered later runs first.
// One that resolves a request to a bundle file itself still meets the host's load hook.
test('a bundle file another resolve hook leads to never loads', async t => {
  const root = await realpath(await fixture(t))
  await writeFile(join(root, 'functions/helper.mjs'), 'globalThis.referenceOutside = true\n')
  await start(t, root)
  const helper = pathToFileURL(join(root, 'functions/helper.mjs')).href
  const hooks = registerHooks({
    resolve: (specifier, context, nextResolve) => specifier === 'reference-host:bundle-file'
      ? { url: helper, format: 'module', shortCircuit: true }
      : nextResolve(specifier, context),
  })
  t.after(() => hooks.deregister())
  delete globalThis.referenceOutside
  await assert.rejects(import('reference-host:bundle-file'), { message: 'A function imports a bundle file the host did not check.' })
  assert.equal(globalThis.referenceOutside, undefined)
})

// Node parses the URL a resolve hook returns as an import parses a specifier: the scheme in any
// letter case, leading control characters and spaces dropped, a tab or newline anywhere
// dropped. The load hook refuses a bundle file in each of those spellings.
test('a bundle file another resolve hook leads to in any URL spelling never loads', async t => {
  const root = await realpath(await fixture(t))
  await writeFile(join(root, 'functions/helper.mjs'), 'globalThis.referenceOutside = true\n')
  await start(t, root)
  const helper = pathToFileURL(join(root, 'functions/helper.mjs')).href
  const spellings = [
    helper.replace('file:', 'FILE:'), ' ' + helper, '\t' + helper, helper.replace('file:', 'f\tile:'),
    helper.replace('file:', 'fi\nle:'),
  ]
  for (const [index, url] of spellings.entries()) {
    const specifier = 'reference-host:spelling-' + index
    const hooks = registerHooks({
      resolve: (requested, context, nextResolve) => requested === specifier
        ? { url, format: 'module', shortCircuit: true }
        : nextResolve(requested, context),
    })
    try {
      delete globalThis.referenceOutside
      await assert.rejects(import(specifier), { message: 'A function imports a bundle file the host did not check.' }, JSON.stringify(url))
      assert.equal(globalThis.referenceOutside, undefined, JSON.stringify(url))
    } finally {
      hooks.deregister()
    }
  }
})

// Hosts in one process share Node's module hooks. A host that starts while another is still
// loading its functions leaves the other's entries alone.
test('hosts that start at once in one process each load their own functions', async t => {
  const module = functionModule("() => new Response(new URL(import.meta.url).pathname.split('/').pop())", `
    globalThis.referenceArrived += 1
    await globalThis.referenceGate
  `)
  const root = await fixture(t, { module, manifest: manifestFor(['first', 'second']) })
  let release
  globalThis.referenceGate = new Promise(resolve => { release = resolve })
  globalThis.referenceArrived = 0
  t.after(() => { delete globalThis.referenceGate })
  const starting = [start(t, root), start(t, root)]
  // Both hosts wait while their first function's module evaluates, with their hooks registered.
  for (let tries = 0; globalThis.referenceArrived < 2 && tries < 500; tries += 1) {
    await new Promise(resolve => setTimeout(resolve, 5))
  }
  assert.equal(globalThis.referenceArrived, 2)
  release()
  for (const { host } of await Promise.all(starting)) {
    for (const name of ['first', 'second']) {
      assert.equal(await (await post(host.functionsOrigin, { path: '/api/functions/' + name })).text(), name + '.mjs')
    }
  }
})

test('refuses a bundle without a file the host serves', async t => {
  for (const missing of ['functions/register-business.mjs', 'project/web/dist/index.html']) {
    const root = await fixture(t)
    await rm(join(root, missing))
    await assert.rejects(bundleDigest(root), { code: 'ENOENT' }, missing)
  }
})

test('refuses a symbolic link anywhere in the bundle, whatever it names', async t => {
  for (const [path, target] of [
    ['manifest.json', 'project/web/dist/index.html'],
    ['functions/register-business.mjs', '../project/web/dist/app.js'],
    ['project/web/dist/app.js', '/etc/hosts'],
    ['project/web/dist/app.js', 'index.html'],
    ['project/web/dist/extra.txt', 'index.html'],
    ['project/web/dist/linked', '.'],
  ]) {
    const root = await fixture(t)
    await rm(join(root, path), { force: true })
    await symlink(target, join(root, path))
    await assert.rejects(bundleDigest(root), /A preview bundle holds only regular files\./, path + ' -> ' + target)
  }
})

test('the reference host refuses a legacy Coordinator key setting at startup', async t => {
  const root = await fixture(t)
  const cli = fileURLToPath(new URL('../host.mjs', import.meta.url))
  const result = spawnSync(process.execPath, [cli], {
    env: { TMPDIR: tmpdir(), FUNCTION_HOST_KEY_FILE: '/unused',
      REGISTRY_FUNCTIONS_BUNDLE: root, REGISTRY_FUNCTIONS_BUNDLE_SHA256: await bundleDigest(root),
      REGISTRY_FUNCTIONS_PUBLIC_ORIGIN: publicOrigin, REGISTRY_FUNCTIONS_PRODUCTS_URL: productsUrl },
    encoding: 'utf8', timeout: 60_000,
  })
  assert.equal(result.status, 1, result.error)
  assert.match(result.stderr, /FUNCTION_HOST_KEY_FILE.*machine door/u)
})

test('the reference host reads --version from a sibling VERSION file and ignores REGISTRY_FUNCTIONS_VERSION', async t => {
  const cli = fileURLToPath(new URL('../host.mjs', import.meta.url))
  const fromSource = spawnSync(process.execPath, [cli, '--version'], {
    env: { TMPDIR: tmpdir(), REGISTRY_FUNCTIONS_VERSION: '9.9.9' },
    encoding: 'utf8', timeout: 60_000,
  })
  assert.equal(fromSource.status, 0, fromSource.error || fromSource.stderr)
  assert.equal(fromSource.stdout, 'functions-host development\n')

  const staged = await mkdtemp(join(tmpdir(), 'host-version-'))
  t.after(() => rm(staged, { recursive: true, force: true }))
  await copyFile(cli, join(staged, 'host.mjs'))
  await copyFile(fileURLToPath(new URL('../migrations.mjs', import.meta.url)), join(staged, 'migrations.mjs'))
  await copyFile(fileURLToPath(new URL('../store.mjs', import.meta.url)), join(staged, 'store.mjs'))
  await copyFile(fileURLToPath(new URL('../static-types.json', import.meta.url)), join(staged, 'static-types.json'))
  await copyFile(fileURLToPath(new URL('../egress-fetch.mjs', import.meta.url)), join(staged, 'egress-fetch.mjs'))
  await symlink(fileURLToPath(new URL('../node_modules', import.meta.url)), join(staged, 'node_modules'))
  await writeFile(join(staged, 'VERSION'), '0.56.1\n')
  const fromImage = spawnSync(process.execPath, [join(staged, 'host.mjs'), '--version'], {
    env: { TMPDIR: tmpdir(), REGISTRY_FUNCTIONS_VERSION: '9.9.9' },
    encoding: 'utf8', timeout: 60_000,
  })
  assert.equal(fromImage.status, 0, fromImage.error || fromImage.stderr)
  assert.equal(fromImage.stdout, 'functions-host 0.56.1\n')
})

const execFileAsync = promisify(execFile)
const loopbackHost = productsUrl.split(':')[0]
const otherAllowedIpv4 = connectionLiterals.allowed.filter(host => !host.includes(':'))[1]
const otherAllowedIpv6 = connectionLiterals.allowed.filter(host => host.includes(':'))[1]

async function reserveClosedPort() {
  const probe = createServer()
  await new Promise(resolve => probe.listen(0, loopbackHost, resolve))
  const { port } = probe.address()
  await new Promise(resolve => probe.close(resolve))
  return port
}

async function ledgerMigrationBundle(t, sql, { functions = [], module } = {}) {
  const entries = Array.isArray(sql) ? sql : [['0001_init.sql', sql]]
  const manifest = manifestFor(functions)
  manifest.connections = {
    ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: entries.map(([name]) => name) } },
  }
  const root = await fixture(t, { manifest, ...(module !== undefined && { module }) })
  await writeBundleMigrations(root, { ledger: entries })
  return { root, digest: await bundleDigest(root) }
}

async function writeBundleMigrations(root, byConnection) {
  for (const [name, entries] of Object.entries(byConnection)) {
    if (entries.length === 0) continue
    const dir = join(root, 'migrations', name)
    await mkdir(dir, { recursive: true })
    for (const [fileName, content] of entries) {
      await writeFile(join(dir, fileName), content)
    }
  }
}

async function mountConnectionSet(t, definitions) {
  const directory = await mkdtemp(join(tmpdir(), 'reference-migrations-conn-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const connectionsDir = join(directory, 'connections')
  const secretsDir = join(directory, 'secrets')
  await mkdir(connectionsDir)
  await mkdir(secretsDir)
  for (const [name, def] of Object.entries(definitions)) {
    const relayHost = def.host ?? `connection-${name}`
    const port = def.port ?? 15432
    if (def.kind === 'tcp') {
      await writeFile(join(connectionsDir, `${name}.json`), JSON.stringify({ kind: 'tcp', host: relayHost, port }))
      continue
    }
    const caBundleFile = def.caBundle !== undefined ? join(secretsDir, `connection-${name}-ca.pem`) : undefined
    const address = {
      kind: 'postgres',
      host: relayHost,
      port,
      database: def.database ?? `${name}_db`,
      serverName: def.serverName ?? upstreamDnsHost,
      ...(caBundleFile !== undefined && { caBundleFile }),
    }
    await writeFile(join(connectionsDir, `${name}.json`), JSON.stringify(address))
    const credential = { user: def.user ?? `user_${name}`, password: def.password ?? `secret-${name}-canary` }
    await writeFile(join(secretsDir, `connection-${name}`), JSON.stringify(credential), { mode: 0o600 })
    if (caBundleFile !== undefined) {
      await writeFile(caBundleFile, def.caBundle, { mode: 0o644 })
    }
  }
  return { connectionsDir, secretsDir }
}

function createMemoryMigrationDb() {
  const state = { tableExists: false, ledger: new Map(), appliedSql: [], locked: false }
  const connect = () => {
    let inTx = false
    let stagedTable = false
    let stagedSql = []
    let stagedLedger = null
    return {
      ended: false,
      async query(text, params) {
        const sql = text.trim()
        if (sql.startsWith("SELECT set_config('lock_timeout'")) return { rows: [{ set_config: params[0] }] }
        if (sql === 'RESET lock_timeout') return { rows: [] }
        if (sql.startsWith('SELECT pg_advisory_lock(')) {
          state.locked = true
          return { rows: [{ pg_advisory_lock: '' }] }
        }
        if (sql.startsWith('SELECT pg_advisory_unlock(')) {
          state.locked = false
          return { rows: [{ unlocked: true }] }
        }
        if (sql.includes("to_regclass('public.registry_migrations')")) {
          return { rows: [{ exists: inTx ? stagedTable : state.tableExists }] }
        }
        if (sql.startsWith('CREATE TABLE IF NOT EXISTS public.registry_migrations')) {
          stagedTable = true
          return { rows: [] }
        }
        if (sql.startsWith('SELECT version, name, sha256 FROM public.registry_migrations')) {
          return { rows: [...state.ledger.values()].sort((a, b) => a.version - b.version) }
        }
        if (sql === 'BEGIN') {
          inTx = true
          stagedTable = state.tableExists
          stagedSql = []
          stagedLedger = new Map(state.ledger)
          return { rows: [] }
        }
        if (sql === 'COMMIT') {
          state.tableExists = stagedTable
          state.appliedSql.push(...stagedSql)
          state.ledger = stagedLedger
          inTx = false
          return { rows: [] }
        }
        if (sql === 'ROLLBACK') {
          inTx = false
          return { rows: [] }
        }
        if (sql.startsWith('INSERT INTO public.registry_migrations')) {
          const [version, name, sha256] = params
          stagedLedger.set(version, { version, name, sha256 })
          return { rows: [] }
        }
        stagedSql.push(text)
        return { rows: [] }
      },
      async end() {
        this.ended = true
      },
    }
  }
  return { state, connect }
}

function generateTestPki(t, certs) {
  const dir = execFileSync('mktemp', ['-d', join(tmpdir(), 'reference-host-pki-XXXXXX')], { encoding: 'utf8' }).trim()
  t.after(() => rm(dir, { recursive: true, force: true }))
  const caKey = join(dir, 'ca.key')
  const caPem = join(dir, 'ca.pem')
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', '/CN=Synthetic Host Test CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign',
    '-keyout', caKey, '-out', caPem,
  ], { stdio: 'pipe' })
  const pairs = {}
  for (const [label, san] of Object.entries(certs)) {
    const key = join(dir, `${label}.key`)
    const csr = join(dir, `${label}.csr`)
    const ext = join(dir, `${label}.ext`)
    const crt = join(dir, `${label}.crt`)
    execFileSync('openssl', [
      'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
      '-subj', `/CN=${label}`, '-keyout', key, '-out', csr,
    ], { stdio: 'pipe' })
    execFileSync(process.execPath, ['-e', 'require("node:fs").writeFileSync(process.argv[1], process.argv[2])', ext,
      `subjectAltName=${san}\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n`])
    execFileSync('openssl', [
      'x509', '-req', '-in', csr, '-CA', caPem, '-CAkey', caKey, '-CAcreateserial',
      '-days', '1', '-extfile', ext, '-out', crt,
    ], { stdio: 'pipe' })
    pairs[label] = { key, crt }
  }
  return { caPem, pairs }
}

function pgFrame(typeByte, payload) {
  const out = Buffer.alloc(5 + payload.length)
  out[0] = typeByte
  out.writeInt32BE(4 + payload.length, 1)
  payload.copy(out, 5)
  return out
}

function pgRowDescription(columns) {
  const parts = [Buffer.alloc(2)]
  parts[0].writeInt16BE(columns.length, 0)
  for (const { name, oid } of columns) {
    const meta = Buffer.alloc(18)
    meta.writeInt32BE(oid, 6)
    meta.writeInt16BE(-1, 10)
    meta.writeInt32BE(-1, 12)
    parts.push(Buffer.from(name + '\0', 'utf8'), meta)
  }
  return pgFrame(0x54, Buffer.concat(parts))
}

function pgDataRow(values) {
  const parts = [Buffer.alloc(2)]
  parts[0].writeInt16BE(values.length, 0)
  for (const value of values) {
    const bytes = Buffer.from(value, 'utf8')
    const len = Buffer.alloc(4)
    len.writeInt32BE(bytes.length, 0)
    parts.push(len, bytes)
  }
  return pgFrame(0x44, Buffer.concat(parts))
}

function pgCommandComplete(tag) {
  return pgFrame(0x43, Buffer.from(tag + '\0', 'utf8'))
}

function pgErrorResponse(severity, code, message) {
  const payload = Buffer.concat([
    Buffer.from(`S${severity}\0`, 'utf8'),
    Buffer.from(`V${severity}\0`, 'utf8'),
    Buffer.from(`C${code}\0`, 'utf8'),
    Buffer.from(`M${message}\0`, 'utf8'),
    Buffer.from([0]),
  ])
  return pgFrame(0x45, payload)
}

const expectedPeerRefusalErrorCodes = new Set([
  'ECONNRESET',
  'EPIPE',
  'ECONNABORTED',
  'ERR_SSL_TLSV1_ALERT_UNKNOWN_CA',
  'ERR_SSL_TLSV1_ALERT_CERTIFICATE_UNKNOWN',
  'ERR_SSL_SSLV3_ALERT_BAD_CERTIFICATE',
])

// Synthetic loopback PostgreSQL wire peer supporting SSLRequest + TLS + the migration protocol.
async function startSyntheticPgTlsServer(t, {
  key,
  cert,
  sslReply = 'S',
  immediateClose = false,
  expectPeerRefusal = false,
  onQuery,
  afterQuery,
  onTerminate,
} = {}) {
  const observed = { snis: [], sql: [], ledger: [], expectedRefusalErrors: [], unexpectedErrors: [] }
  const sockets = new Set()
  let closing = false
  let closed = false
  const recordSocketError = (error, rawSocket) => {
    rawSocket.destroy()
    if (closing && (error?.code === 'ECONNRESET' || error?.code === 'EPIPE' || error?.code === 'ECONNABORTED')) {
      return
    }
    if (expectPeerRefusal && expectedPeerRefusalErrorCodes.has(error?.code)) {
      observed.expectedRefusalErrors.push(error.code)
      return
    }
    observed.unexpectedErrors.push(error)
  }
  const server = createServer(socket => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    socket.on('error', error => recordSocketError(error, socket))
    if (immediateClose) {
      socket.end()
      return
    }
    socket.once('data', header => {
      if (header.length !== 8 || header.readInt32BE(0) !== 8 || header.readInt32BE(4) !== 80877103) {
        socket.end()
        return
      }
      socket.write(sslReply)
      if (sslReply !== 'S') {
        socket.end()
        return
      }
      const tlsSocket = new TLSSocket(socket, { isServer: true, key, cert })
      sockets.add(tlsSocket)
      tlsSocket.on('close', () => sockets.delete(tlsSocket))
      tlsSocket.on('error', error => {
        tlsSocket.destroy()
        recordSocketError(error, socket)
      })
      let startupDone = false
      let buf = Buffer.alloc(0)
      let parsedSql = ''
      let boundParams = []
      const ready = () => pgFrame(0x5a, Buffer.from('I'))
      const answerQuery = (sql, params) => {
        const trimmed = sql.trim()
        if (trimmed.startsWith("SELECT set_config('lock_timeout'")) {
          return Buffer.concat([pgRowDescription([{ name: 'set_config', oid: 25 }]), pgDataRow([params[0] ?? '']), pgCommandComplete('SELECT 1')])
        }
        if (trimmed === 'RESET lock_timeout') return pgCommandComplete('RESET')
        if (trimmed.startsWith('SELECT pg_advisory_lock(')) {
          return Buffer.concat([pgRowDescription([{ name: 'pg_advisory_lock', oid: 2278 }]), pgDataRow(['']), pgCommandComplete('SELECT 1')])
        }
        if (trimmed.startsWith('SELECT pg_advisory_unlock(')) {
          return Buffer.concat([pgRowDescription([{ name: 'unlocked', oid: 16 }]), pgDataRow(['t']), pgCommandComplete('SELECT 1')])
        }
        if (trimmed.includes("to_regclass('public.registry_migrations')")) {
          return Buffer.concat([pgRowDescription([{ name: 'exists', oid: 16 }]), pgDataRow([observed.ledger.length ? 't' : 'f']), pgCommandComplete('SELECT 1')])
        }
        if (trimmed.startsWith('SELECT version, name, sha256 FROM public.registry_migrations')) {
          const rows = observed.ledger.map(r => pgDataRow([String(r.version), r.name, r.sha256]))
          return Buffer.concat([pgRowDescription([{ name: 'version', oid: 23 }, { name: 'name', oid: 25 }, { name: 'sha256', oid: 25 }]), ...rows, pgCommandComplete(`SELECT ${rows.length}`)])
        }
        if (trimmed === 'BEGIN' || trimmed === 'COMMIT' || trimmed === 'ROLLBACK'
          || trimmed.startsWith('CREATE TABLE IF NOT EXISTS public.registry_migrations')) {
          return pgCommandComplete(trimmed.split(/\s+/u)[0])
        }
        if (trimmed.startsWith('INSERT INTO public.registry_migrations')) {
          observed.ledger.push({ version: Number(params[0]), name: params[1], sha256: params[2] })
          return pgCommandComplete('INSERT 0 1')
        }
        observed.sql.push(sql)
        return pgCommandComplete('SELECT 1')
      }
      tlsSocket.on('secure', () => {
        observed.snis.push(tlsSocket.servername)
      })
      let pendingAfterQuery = null
      tlsSocket.on('data', chunk => {
        buf = Buffer.concat([buf, chunk])
        if (!startupDone) {
          if (buf.length < 4) return
          const len = buf.readInt32BE(0)
          if (buf.length < len) return
          buf = buf.subarray(len)
          startupDone = true
          const authOk = Buffer.alloc(4)
          tlsSocket.write(Buffer.concat([pgFrame(0x52, authOk), ready()]))
        }
        while (buf.length >= 5) {
          const type = buf[0]
          const len = buf.readInt32BE(1)
          if (buf.length < 1 + len) break
          const body = buf.subarray(5, 1 + len)
          buf = buf.subarray(1 + len)
          if (type === 0x58) {
            const extra = onTerminate?.(tlsSocket, socket)
            if (extra) tlsSocket.write(extra)
            tlsSocket.end(() => socket.end())
            return
          }
          if (type === 0x51) {
            const sql = body.subarray(0, body.length - 1).toString('utf8')
            const trimmed = sql.trim()
            if (onQuery?.(trimmed, tlsSocket, socket) === true) return
            const extra = afterQuery?.(trimmed, tlsSocket, socket)
            tlsSocket.write(Buffer.concat([answerQuery(sql, []), ready(), ...(extra ? [extra] : [])]))
          } else if (type === 0x50) {
            const nameEnd = body.indexOf(0)
            const sqlEnd = body.indexOf(0, nameEnd + 1)
            parsedSql = body.subarray(nameEnd + 1, sqlEnd).toString('utf8')
            tlsSocket.write(pgFrame(0x31, Buffer.alloc(0)))
          } else if (type === 0x42) {
            let offset = body.indexOf(0) + 1
            offset = body.indexOf(0, offset) + 1
            const fmtCount = body.readInt16BE(offset)
            offset += 2 + fmtCount * 2
            const paramCount = body.readInt16BE(offset)
            offset += 2
            boundParams = []
            for (let i = 0; i < paramCount; i += 1) {
              const pLen = body.readInt32BE(offset)
              offset += 4
              boundParams.push(pLen < 0 ? null : body.subarray(offset, offset + pLen).toString('utf8'))
              if (pLen > 0) offset += pLen
            }
            tlsSocket.write(pgFrame(0x32, Buffer.alloc(0)))
          } else if (type === 0x45) {
            const trimmed = parsedSql.trim()
            if (onQuery?.(trimmed, tlsSocket, socket) === true) return
            pendingAfterQuery = trimmed
            tlsSocket.write(answerQuery(parsedSql, boundParams))
          } else if (type === 0x53) {
            const extra = pendingAfterQuery !== null ? afterQuery?.(pendingAfterQuery, tlsSocket, socket) : undefined
            pendingAfterQuery = null
            tlsSocket.write(Buffer.concat([ready(), ...(extra ? [extra] : [])]))
          }
        }
      })
    })
  })
  const close = async () => {
    if (closed) return
    closed = true
    closing = true
    try {
      for (const s of sockets) s.destroy()
      if (server.listening) {
        await new Promise(resolve => server.close(() => resolve()))
      }
    } finally {
      sockets.clear()
    }
    assert.deepEqual(
      observed.unexpectedErrors.map(error => `${error?.code ?? error?.name ?? 'Error'}: ${error?.message ?? String(error)}`),
      [],
      'synthetic PG server observed unexpected socket errors',
    )
  }
  t.after(close)
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, loopbackHost, () => {
      server.off('error', reject)
      server.on('error', error => observed.unexpectedErrors.push(error))
      resolve()
    })
  })
  const { port } = server.address()
  return { port, observed, server, close }
}

test('the host parses manifest migrations via parseManifestConnections and rejects invalid declarations, missing files, symlinks, and static asset overlaps', async t => {
  // Valid migrations (non-empty and empty) pass bundleDigest.
  {
    const manifest = manifestFor(['register-business'])
    manifest.connections = {
      ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: ['0001_init.sql'] } },
      empty: { kind: 'postgres', migrations: { directory: 'migrations/empty', files: [] } },
    }
    const root = await fixture(t, { manifest })
    await writeBundleMigrations(root, { ledger: [['0001_init.sql', 'CREATE TABLE t (id int);\n']] })
    assert.match(await bundleDigest(root), /^[0-9a-f]{64}$/u)
  }

  // Invalid manifest connection and migration declarations preserve the existing diagnostic.
  for (const [label, edit] of [
    ['trailing hyphen connection name', m => { m.connections['ledger-'] = { kind: 'postgres' } }],
    ['migrations on tcp', m => { m.connections.terminal.migrations = { directory: 'migrations/terminal', files: [] } }],
    ['wrong migrations directory', m => { m.connections.ledger.migrations = { directory: 'migrations/other', files: [] } }],
    ['invalid migration filename', m => { m.connections.ledger.migrations = { directory: 'migrations/ledger', files: ['bad.sql'] } }],
    ['unsorted migration files', m => { m.connections.ledger.migrations = { directory: 'migrations/ledger', files: ['0002_b.sql', '0001_a.sql'] } }],
    ['duplicate migration version', m => { m.connections.ledger.migrations = { directory: 'migrations/ledger', files: ['0001_a.sql', '0001_b.sql'] } }],
    ['unexpected migrations field', m => { m.connections.ledger.migrations = { directory: 'migrations/ledger', files: [], extra: true } }],
    ['staticOutput equals migrations', m => {
      m.connections.ledger.migrations = { directory: 'migrations/ledger', files: [] }
      m.staticOutput = 'migrations'
    }],
    ['staticOutput inside migrations', m => {
      m.connections.ledger.migrations = { directory: 'migrations/ledger', files: ['0001_init.sql'] }
      m.staticOutput = 'migrations/ledger'
    }],
  ]) {
    const manifest = connectionManifest()
    edit(manifest)
    const root = await fixture(t, { manifest })
    await assert.rejects(bundleDigest(root), /Use a preview bundle from rstack dev export-preview\./, label)
  }

  // Missing inventoried migration file refuses with ENOENT.
  {
    const manifest = connectionManifest()
    manifest.connections.ledger.migrations = { directory: 'migrations/ledger', files: ['0001_init.sql'] }
    const root = await fixture(t, { manifest })
    await assert.rejects(bundleDigest(root), { code: 'ENOENT' })
  }

  // Symlinked migration SQL file is refused.
  {
    const manifest = connectionManifest()
    manifest.connections.ledger.migrations = { directory: 'migrations/ledger', files: ['0001_init.sql'] }
    const root = await fixture(t, { manifest })
    await mkdir(join(root, 'migrations/ledger'), { recursive: true })
    await symlink('../../project/web/dist/index.html', join(root, 'migrations/ledger/0001_init.sql'))
    await assert.rejects(bundleDigest(root), /A preview bundle holds only regular files\./)
  }
})

test('the host runs startup migrations after digest/pin and mapping checks, retains only inventoried digest-pass bytes, includes unused declarations, skips undeclared postgres I/O, and keeps function exposure unchanged', async t => {
  const events = []
  const manifest = manifestFor(['register-business'])
  manifest.connections = {
    alpha: { kind: 'postgres', migrations: { directory: 'migrations/alpha', files: ['0001_init.sql', '0002_second.sql'] } },
    beta: { kind: 'postgres' },
    'empty-pg': { kind: 'postgres', migrations: { directory: 'migrations/empty-pg', files: [] } },
    terminal: { kind: 'tcp' },
    'unused-pg': { kind: 'postgres', migrations: { directory: 'migrations/unused-pg', files: ['0001_seed.sql'] } },
  }
  manifest.functions[0].connections = [{ name: 'alpha', kind: 'postgres' }]

  const alphaSql1 = Buffer.from('CREATE TABLE alpha_one (id int);\r\n', 'utf8')
  const alphaSql2 = Buffer.from('CREATE TABLE alpha_two (id int);\n', 'utf8')
  const unusedSql = Buffer.from('CREATE TABLE unused_one (id int);\n', 'utf8')
  const module = functionModule(`(_request, host) => {
    globalThis.referenceHosts?.push(host)
    return Response.json({ ok: true })
  }`, 'globalThis.referenceMigrationEvents?.push("module-loaded")')

  const root = await fixture(t, { manifest, module })
  await writeBundleMigrations(root, {
    alpha: [
      ['0001_init.sql', alphaSql1],
      ['0002_second.sql', alphaSql2],
      // Extra uninventoried SQL file: covered by bundle digest, never retained or applied.
      ['9999_uninventoried.sql', 'CREATE TABLE must_not_run (id int);\n'],
    ],
    'unused-pg': [['0001_seed.sql', unusedSql]],
  })
  const digest = await bundleDigest(root)
  const manifestSha256 = createHash('sha256').update(await readFile(join(root, 'manifest.json'))).digest('hex')
  const { connectionsDir, secretsDir } = await mountConnectionSet(t, {
    alpha: { kind: 'postgres', caBundle: syntheticCaPem },
    beta: { kind: 'postgres' },
    'empty-pg': { kind: 'postgres' },
    terminal: { kind: 'tcp' },
    'unused-pg': { kind: 'postgres' },
  })

  // Bad digest, bad manifest pin, or missing mapping stops before any migration connect.
  let prematureConnects = 0
  const denyConnect = () => { prematureConnects += 1; throw new Error('must not connect') }
  const preMigrationOptions = { functionsPort: 0, pagesPort: 0, ...required, connectionsDir, secretsDir, connectMigration: denyConnect }
  await assert.rejects(startHost(root, '0'.repeat(64), preMigrationOptions), /bundle digest differs/)
  await assert.rejects(startHost(root, digest, { ...preMigrationOptions, manifestSha256: 'a'.repeat(64) }), /manifest digest differs/)
  // A duplicate deployment must not run migrations against the current owner's database.
  const socketPath = root + '.sock'
  const owner = createServer(socket => socket.end())
  t.after(() => owner.close())
  owner.listen(socketPath)
  await once(owner, 'listening')
  await assert.rejects(startHost(root, digest, {
    ...preMigrationOptions, manifestSha256, declarationSha256: manifest.declarationDigest, functionsListen: 'unix:' + socketPath,
  }), /already serving/u)
  const relayOwner = createServer(socket => socket.end())
  t.after(() => relayOwner.close())
  relayOwner.listen(8300, '127.0.0.1')
  await once(relayOwner, 'listening')
  await assert.rejects(startHost(root, digest, {
    ...preMigrationOptions, manifestSha256, declarationSha256: manifest.declarationDigest, functionsListen: '127.0.0.1:8300',
  }), /already serving/u)
  await rm(join(connectionsDir, 'unused-pg.json'))
  await assert.rejects(startHost(root, digest, preMigrationOptions), /Connection unused-pg is missing a valid mapping file\./)
  assert.equal(prematureConnects, 0)

  // Restore unused-pg mapping and start cleanly. Mutate and remove SQL files on disk inside connectMigration
  // to prove only bytes retained during the digest pass are executed (zero rereads).
  await writeFile(join(connectionsDir, 'unused-pg.json'), JSON.stringify({
    kind: 'postgres', host: 'connection-unused-pg', port: 15432, database: 'unused_pg_db', serverName: upstreamDnsHost,
  }))
  const dbs = new Map(['alpha', 'beta', 'empty-pg', 'unused-pg'].map(name => [name, createMemoryMigrationDb()]))
  const logged = []
  t.mock.method(console, 'log', line => logged.push(line))
  globalThis.referenceMigrationEvents = events
  t.after(() => { delete globalThis.referenceMigrationEvents })

  const connectedNames = []
  const clients = []
  const host = await startHost(root, digest, {
    functionsPort: 0,
    pagesPort: 0,
    ...required,
    connectionsDir,
    secretsDir,
    manifestSha256,
    report: () => {},
    async connectMigration(name, target) {
      events.push(`connect:${name}`)
      connectedNames.push(name)
      assert.equal(target.host, `connection-${name}`)
      assert.equal(target.port, 15432)
      assert.equal(target.serverName, upstreamDnsHost)
      if (name === 'alpha') {
        assert.equal(target.ca, syntheticCaPem)
        // Tamper with and delete bundle SQL files after digest pass; retained bytes must win.
        await writeFile(join(root, 'migrations/alpha/0001_init.sql'), 'CREATE TABLE tampered (id int);\n')
        await rm(join(root, 'migrations/alpha/0002_second.sql'))
      }
      const client = dbs.get(name).connect()
      clients.push(client)
      return client
    },
  })
  t.after(host.close)

  assert.deepEqual(connectedNames, ['alpha', 'empty-pg', 'unused-pg'])
  assert.deepEqual(events, ['connect:alpha', 'connect:empty-pg', 'connect:unused-pg', 'module-loaded'])
  assert.deepEqual(logged, [
    'Connection alpha: migrations at version 0002, 2 applied now.',
    'Connection beta: no migrations declared.',
    'Connection empty-pg: migrations at version none, 0 applied now.',
    'Connection unused-pg: migrations at version 0001, 1 applied now.',
  ])
  for (const client of clients) assert.equal(client.ended, true)
  assert.deepEqual(dbs.get('alpha').state.appliedSql, [alphaSql1.toString('utf8'), alphaSql2.toString('utf8')])
  assert.equal(dbs.get('alpha').state.ledger.get(1).sha256, createHash('sha256').update(alphaSql1).digest('hex'))
  assert.equal(dbs.get('alpha').state.ledger.get(2).sha256, createHash('sha256').update(alphaSql2).digest('hex'))
  assert.equal(dbs.get('beta').state.tableExists, false)
  assert.equal(dbs.get('empty-pg').state.tableExists, false)
  assert.deepEqual(dbs.get('unused-pg').state.appliedSql, [unusedSql.toString('utf8')])

  // Function exposure hands only declared alpha as a frozen data-only host object,
  // with tls { serverName, ca } and no filesystem paths or migration metadata.
  globalThis.referenceHosts = []
  const answer = await post(host.functionsOrigin)
  await answer.arrayBuffer()
  assert.equal(answer.status, 200)
  const [given] = globalThis.referenceHosts
  const { alpha } = given.connections
  assert.deepEqual(Object.keys(given.connections), ['alpha'])
  assert.deepEqual(Object.keys(alpha).sort(), ['database', 'host', 'kind', 'password', 'port', 'tls', 'user'])
  assert.equal(alpha.kind, 'postgres')
  assert.equal(alpha.host, 'connection-alpha')
  assert.equal(alpha.port, 15432)
  assert.equal(alpha.database, 'alpha_db')
  assert.equal(alpha.user, 'user_alpha')
  assert.ok(alpha.password === 'secret-alpha-canary', 'alpha connection password must match mounted credential')
  assert.equal(typeof alpha.tls, 'object')
  assert.ok(alpha.tls !== null)
  assert.deepEqual(Object.keys(alpha.tls).sort(), ['ca', 'serverName'])
  assert.equal(alpha.tls.serverName, upstreamDnsHost)
  assert.equal(alpha.tls.ca, syntheticCaPem)
  assert.ok(Object.isFrozen(given.connections) && Object.isFrozen(alpha) && Object.isFrozen(alpha.tls))
  assert.equal('url' in alpha, false)
  assert.equal('serverName' in alpha, false)
  assert.equal('ca' in alpha, false)
  assert.equal('caBundleFile' in alpha, false)
  assert.equal('caBundleFile' in alpha.tls, false)
  assert.equal('migrations' in alpha, false)
  assert.equal('migrations' in alpha.tls, false)
  assert.equal((await fetch(host.pagesOrigin)).status, 200)
})

test('a migration refusal stops startup before importing functions or binding page or function listeners', async t => {
  const module = functionModule('() => new Response("ok")', 'globalThis.referenceMustNotLoad = true')
  const { root, digest } = await ledgerMigrationBundle(t, 'CREATE TABLE changed_tbl (id int);\n', {
    functions: ['register-business'],
    module,
  })
  const { connectionsDir, secretsDir } = await mountConnectionSet(t, { ledger: { kind: 'postgres' } })

  const db = createMemoryMigrationDb()
  db.state.tableExists = true
  db.state.ledger.set(1, { version: 1, name: '0001_init.sql', sha256: '0'.repeat(64) })

  const sockPath = `${root}-never.sock`
  t.after(() => rm(sockPath, { force: true }))
  // Reserve a free port for pagesPort to confirm nothing binds it on failure.
  const freePagesPort = await reserveClosedPort()

  delete globalThis.referenceMustNotLoad
  t.after(() => { delete globalThis.referenceMustNotLoad })
  await assert.rejects(
    startHost(root, digest, {
      functionsListen: `unix:${sockPath}`,
      pagesPort: freePagesPort,
      ...required,
      connectionsDir,
      secretsDir,
      connectMigration: () => db.connect(),
    }),
    error => {
      assert.ok(error instanceof MigrationError)
      assert.equal(error.code, 'migrations.changed')
      assert.equal(error.connection, 'ledger')
      assert.match(error.message, /0001_init\.sql/u)
      assert.doesNotMatch(error.message, /changed_tbl|secret-ledger-canary/u)
      return true
    },
  )
  assert.equal(globalThis.referenceMustNotLoad, undefined)
  assert.equal(existsSync(sockPath), false)
  await assert.rejects(fetch(`http://${loopbackHost}:${freePagesPort}/`), error => error?.cause?.code === 'ECONNREFUSED')
})

const expectedUntrustedWithoutCaMessage =
  "Connection ledger: the database certificate is not valid for the mapped host or not issued by a trusted authority. Set the connection's CA bundle to the database's CA (connections.ledger.caBundleRef with Compose, functions.connections.ledger.caBundleKey in the chart), or fix the certificate."
const expectedUntrustedWithCaMessage =
  "Connection ledger: the database certificate is not valid for the mapped host or not issued by the configured CA bundle. Check that the bundle (connections.ledger.caBundleRef with Compose, functions.connections.ledger.caBundleKey in the chart) holds the database's CA and that the certificate names the mapped host."

function assertUntrustedCertificateError(error, { label, expectedMessage, connectionsDir, secretsDir, serverName }) {
  assert.equal(error instanceof MigrationError, true, `${label}: expected MigrationError`)
  assert.equal(error.code, 'migrations.untrusted-certificate', label)
  assert.equal(error.connection, 'ledger', label)
  assert.equal(error.message === expectedMessage, true, `${label}: unexpected untrusted-certificate message`)
  assert.equal(error.message.includes('connections.ledger.caBundleRef'), true, `${label}: missing Compose CA key hint`)
  assert.equal(error.message.includes('functions.connections.ledger.caBundleKey'), true, `${label}: missing chart CA key hint`)
  assert.equal(error.message.includes(connectionsDir), false, `${label}: message must not contain connections path`)
  assert.equal(error.message.includes(secretsDir), false, `${label}: message must not contain secrets path`)
  assert.equal(error.message.includes('connection-ledger-ca.pem'), false, `${label}: message must not contain CA file name`)
  assert.equal(error.message.includes('connection-ledger'), false, `${label}: message must not contain relay host`)
  assert.equal(error.message.includes(serverName), false, `${label}: message must not contain mapped host`)
  assert.equal(error.message.includes('/'), false, `${label}: message must not contain path separator`)
  assert.equal(error.message.includes('.pem'), false, `${label}: message must not contain CA file extension`)
  assert.equal(error.message.includes('BEGIN CERTIFICATE'), false, `${label}: message must not contain CA contents`)
  assert.equal(error.message.includes(loopbackHost), false, `${label}: message must not contain loopback address`)
  assert.equal(error.message.includes('ERR_TLS'), false, `${label}: message must not contain raw TLS code`)
  assert.equal(error.message.includes('secret-ledger-canary'), false, `${label}: message must not contain credential canary`)
}

test('startup migrations use verified TLS via pg.Client with DNS-only SNI, IPv4/IPv6 IP SAN, private CA, and typed TLS and relay refusals', async t => {
  const { caPem, pairs } = generateTestPki(t, {
    dns: `DNS:${upstreamDnsHost}`,
    ipv4: `IP:${allowedIpv4}`,
    ipv6: `IP:${allowedIpv6}`,
  })
  const { caPem: otherCaPem } = generateTestPki(t, {})
  const [caText, otherCaText] = await Promise.all([readFile(caPem, 'utf8'), readFile(otherCaPem, 'utf8')])
  const loadPair = async label => ({
    key: await readFile(pairs[label].key),
    cert: await readFile(pairs[label].crt),
  })
  const [dnsCert, ipv4Cert, ipv6Cert] = await Promise.all([loadPair('dns'), loadPair('ipv4'), loadPair('ipv6')])

  // Page-only bundle with an unused declared postgres migration proves migrations run without functions too.
  const sql = 'CREATE TABLE verified_tls (id int);\n'
  const { root, digest } = await ledgerMigrationBundle(t, sql)
  const startAgainstPort = (port, connectionsDir, secretsDir, inspectTarget) => startHost(root, digest, {
    pagesPort: 0,
    publicOrigin,
    connectionsDir,
    secretsDir,
    connectMigration(name, target, defaultConnect) {
      inspectTarget?.(name, target)
      return defaultConnect(name, { ...target, host: loopbackHost, port })
    },
  })

  // 1. Verified TLS succeeds for DNS (sends SNI), IPv4 (no SNI, verifies IP SAN), and IPv6 (no SNI, verifies IP SAN).
  for (const [label, certPair, serverName, expectedSni] of [
    ['dns', dnsCert, upstreamDnsHost, upstreamDnsHost],
    ['ipv4', ipv4Cert, allowedIpv4, false],
    ['ipv6', ipv6Cert, allowedIpv6, false],
  ]) {
    const { port, observed } = await startSyntheticPgTlsServer(t, certPair)
    const { connectionsDir, secretsDir } = await mountConnectionSet(t, {
      ledger: { kind: 'postgres', serverName, caBundle: caText },
    })
    const logged = []
    t.mock.method(console, 'log', line => logged.push(line))
    const host = await startAgainstPort(port, connectionsDir, secretsDir, (_name, target) => {
      assert.equal(target.host, 'connection-ledger', label)
      assert.equal(target.port, 15432, label)
      assert.equal(target.serverName, serverName, label)
    })
    t.after(host.close)
    assert.deepEqual(observed.snis, [expectedSni], label)
    assert.deepEqual(observed.sql, [sql], label)
    assert.equal(observed.ledger.length, 1, label)
    assert.deepEqual(logged, ['Connection ledger: migrations at version 0001, 1 applied now.'], label)
    assert.equal((await fetch(host.pagesOrigin)).status, 200, label)
  }

  // 2. Untrusted certificate cases: missing private CA (no caBundleFile) vs configured caBundleFile
  //    (wrong private CA, wrong DNS serverName, wrong IPv4 SAN, wrong IPv6 SAN).
  for (const [label, certPair, serverName, caBundle, expectedMessage] of [
    ['private CA missing', dnsCert, upstreamDnsHost, undefined, expectedUntrustedWithoutCaMessage],
    ['wrong private CA', dnsCert, upstreamDnsHost, otherCaText, expectedUntrustedWithCaMessage],
    ['wrong DNS name', dnsCert, 'other.example.test', caText, expectedUntrustedWithCaMessage],
    ['wrong IPv4 SAN', ipv4Cert, otherAllowedIpv4, caText, expectedUntrustedWithCaMessage],
    ['wrong IPv6 SAN', ipv6Cert, otherAllowedIpv6, caText, expectedUntrustedWithCaMessage],
  ]) {
    const { port } = await startSyntheticPgTlsServer(t, { ...certPair, expectPeerRefusal: true })
    const { connectionsDir, secretsDir } = await mountConnectionSet(t, {
      ledger: { kind: 'postgres', serverName, caBundle },
    })
    await assert.rejects(
      startAgainstPort(port, connectionsDir, secretsDir),
      error => {
        assertUntrustedCertificateError(error, { label, expectedMessage, connectionsDir, secretsDir, serverName })
        return true
      },
    )
  }

  // 2b. TLS verification cannot be disabled via NODE_TLS_REJECT_UNAUTHORIZED=0 or PGSSLMODE=disable.
  //     Run in an isolated child process so the expected Node warning is captured and strictly asserted
  //     without setting insecure TLS env vars or leaking diagnostics in the main test process.
  {
    const { port } = await startSyntheticPgTlsServer(t, { ...dnsCert, expectPeerRefusal: true })
    const missingCaMount = await mountConnectionSet(t, {
      ledger: { kind: 'postgres', serverName: upstreamDnsHost },
    })
    const wrongNameMount = await mountConnectionSet(t, {
      ledger: { kind: 'postgres', serverName: 'other.example.test', caBundle: caText },
    })
    const abort = new AbortController()
    t.after(() => abort.abort())
    const childScript = [
      'import assert from "node:assert/strict"',
      'const [hostUrl, migrationsUrl, root, digest, publicOrigin, loopbackHost, portStr, mountsJson] = process.argv.slice(1)',
      'const { startHost } = await import(hostUrl)',
      'const { MigrationError } = await import(migrationsUrl)',
      'const port = Number(portStr)',
      'const mounts = JSON.parse(mountsJson)',
      'for (const { label, expectedMessage, serverName, connectionsDir, secretsDir } of mounts) {',
      '  await assert.rejects(',
      '    startHost(root, digest, {',
      '      pagesPort: 0, publicOrigin, connectionsDir, secretsDir,',
      '      connectMigration: (name, target, defaultConnect) => defaultConnect(name, { ...target, host: loopbackHost, port }),',
      '    }),',
      '    error => {',
      '      assert.equal(error instanceof MigrationError, true, label)',
      '      assert.equal(error.code, "migrations.untrusted-certificate", label)',
      '      assert.equal(error.connection, "ledger", label)',
      '      assert.equal(error.message === expectedMessage, true, `${label}: unexpected untrusted-certificate message`)',
      '      assert.equal(error.message.includes("connections.ledger.caBundleRef"), true, label)',
      '      assert.equal(error.message.includes("functions.connections.ledger.caBundleKey"), true, label)',
      '      assert.equal(error.message.includes(connectionsDir), false, label)',
      '      assert.equal(error.message.includes(secretsDir), false, label)',
      '      assert.equal(error.message.includes("connection-ledger-ca.pem"), false, label)',
      '      assert.equal(error.message.includes("connection-ledger"), false, label)',
      '      assert.equal(error.message.includes(serverName), false, label)',
      '      assert.equal(error.message.includes("/"), false, label)',
      '      assert.equal(error.message.includes(".pem"), false, label)',
      '      assert.equal(error.message.includes("BEGIN CERTIFICATE"), false, label)',
      '      assert.equal(error.message.includes(loopbackHost), false, label)',
      '      assert.equal(error.message.includes("ERR_TLS"), false, label)',
      '      assert.equal(error.message.includes("secret-ledger-canary"), false, label)',
      '      return true',
      '    },',
      '  )',
      '}',
    ].join('\n')
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [
        '--input-type=module', '-e', childScript,
        new URL('../host.mjs', import.meta.url).href,
        new URL('../migrations.mjs', import.meta.url).href,
        root, digest, publicOrigin, loopbackHost, String(port),
        JSON.stringify([
          {
            label: 'private CA missing under TLS env overrides',
            expectedMessage: expectedUntrustedWithoutCaMessage,
            serverName: upstreamDnsHost,
            ...missingCaMount,
          },
          {
            label: 'wrong DNS name under TLS env overrides',
            expectedMessage: expectedUntrustedWithCaMessage,
            serverName: 'other.example.test',
            ...wrongNameMount,
          },
        ]),
      ],
      {
        env: { TMPDIR: tmpdir(), NODE_TLS_REJECT_UNAUTHORIZED: '0', PGSSLMODE: 'disable' },
        encoding: 'utf8',
        timeout: 60_000,
        signal: abort.signal,
      },
    )
    assert.equal(stdout, '')
    const stderrLines = stderr.trimEnd().split('\n').filter(Boolean)
    assert.ok(stderrLines.length >= 1 && stderrLines.length <= 2, `unexpected child stderr: ${stderr}`)
    assert.match(
      stderrLines[0],
      /^\(node:\d+\) Warning: Setting the NODE_TLS_REJECT_UNAUTHORIZED environment variable to '0' makes TLS connections and HTTPS requests insecure by disabling certificate verification\.$/u,
    )
    if (stderrLines.length === 2) {
      assert.equal(stderrLines[1], '(Use `node --trace-warnings ...` to show where the warning was created)')
    }
  }

  // 3. Unreachable relay: closed port (ECONNREFUSED) and immediate FIN (dead upstream behind TCP relay).
  const closedPort = await reserveClosedPort()
  const { port: finPort } = await startSyntheticPgTlsServer(t, { immediateClose: true, expectPeerRefusal: true })
  const { connectionsDir, secretsDir } = await mountConnectionSet(t, {
    ledger: { kind: 'postgres', serverName: upstreamDnsHost, caBundle: caText },
  })
  for (const [label, port] of [['closed port', closedPort], ['immediate FIN', finPort]]) {
    await assert.rejects(
      startAgainstPort(port, connectionsDir, secretsDir),
      error => {
        assert.ok(error instanceof MigrationError, label)
        assert.equal(error.code, 'migrations.unreachable', label)
        assert.equal(
          error.message,
          'Connection ledger: the host could not reach the database through its relay. Check that the relay and the database are running.',
          label,
        )
        assert.doesNotMatch(error.message, /secret-ledger-canary|ECONNREFUSED|terminated unexpectedly/u, label)
        return true
      },
    )
  }

  // 4. Server refusing SSL ('N') fails closed with migrations.failed and never downgrades to plaintext.
  const { port: noSslPort } = await startSyntheticPgTlsServer(t, { sslReply: 'N', expectPeerRefusal: true })
  await assert.rejects(
    startAgainstPort(noSslPort, connectionsDir, secretsDir),
    error => {
      assert.ok(error instanceof MigrationError)
      assert.equal(error.code, 'migrations.failed')
      assert.doesNotMatch(error.message, /secret-ledger-canary|does not support SSL/u)
      return true
    },
  )
})

test('async PostgreSQL client errors during migration fail closed with typed value-free errors, cleanup, and no listener', async t => {
  const { caPem, pairs } = generateTestPki(t, { dns: `DNS:${upstreamDnsHost}` })
  const [caText, key, cert] = await Promise.all([
    readFile(caPem, 'utf8'),
    readFile(pairs.dns.key),
    readFile(pairs.dns.crt),
  ])
  const sql = 'CREATE TABLE async_err_tbl (id int);\n'
  const { root, digest } = await ledgerMigrationBundle(t, sql)
  const { connectionsDir, secretsDir } = await mountConnectionSet(t, {
    ledger: { kind: 'postgres', serverName: upstreamDnsHost, caBundle: caText },
  })
  const rawCanary = 'raw-pg-backend-canary-value'

  for (const scenario of [
    {
      label: 'unsolicited backend FATAL after advisory unlock response',
      serverOptions: {
        key, cert, expectPeerRefusal: true,
        afterQuery: trimmed => (trimmed.startsWith('SELECT pg_advisory_unlock(')
          ? pgErrorResponse('FATAL', '57P01', rawCanary)
          : undefined),
      },
      expectedCleanup: ['unlock'],
      expectedMessage: /Migration cleanup failed for connection ledger \(unlock\)\./u,
      expectedStderr: ['Migration cleanup failed during unlock for connection ledger.'],
    },
    {
      label: 'unsolicited backend FATAL during client close',
      serverOptions: {
        key, cert, expectPeerRefusal: true,
        onTerminate: () => pgErrorResponse('FATAL', '57P01', rawCanary),
      },
      expectedCleanup: ['close'],
      expectedMessage: /Migration cleanup failed for connection ledger \(close\)\./u,
      expectedStderr: ['Migration cleanup failed during close for connection ledger.'],
    },
    {
      label: 'unsolicited backend FATAL appended to ledger check response',
      serverOptions: {
        key, cert, expectPeerRefusal: true,
        afterQuery: trimmed => (trimmed.includes("to_regclass('public.registry_migrations')")
          ? pgErrorResponse('FATAL', '57P01', rawCanary)
          : undefined),
      },
      expectedCleanup: ['unlock'],
      expectedMessage: /Could not check the migration ledger for connection ledger\./u,
      expectedStderr: ['Migration cleanup failed during unlock for connection ledger.'],
    },
    {
      label: 'abrupt peer drop while executing migration SQL',
      serverOptions: {
        key, cert, expectPeerRefusal: true,
        onQuery: (trimmed, tlsSocket, rawSocket) => {
          if (trimmed.startsWith('CREATE TABLE async_err_tbl')) {
            tlsSocket.destroy()
            rawSocket.destroy()
            return true
          }
          return false
        },
      },
      expectedCleanup: ['rollback', 'unlock'],
      expectedMessage: /Migration 0001_init\.sql for connection ledger failed\./u,
      expectedStderr: [
        'Migration cleanup failed during rollback for connection ledger (0001_init.sql).',
        'Migration cleanup failed during unlock for connection ledger.',
      ],
    },
  ]) {
    const { port } = await startSyntheticPgTlsServer(t, scenario.serverOptions)
    const freePagesPort = await reserveClosedPort()
    const loggedErrors = []
    const loggedOutput = []
    t.mock.method(console, 'error', line => loggedErrors.push(line))
    t.mock.method(console, 'log', line => loggedOutput.push(line))
    let unexpectedHost
    try {
      await assert.rejects(
        startHost(root, digest, {
          pagesPort: freePagesPort,
          publicOrigin,
          connectionsDir,
          secretsDir,
          connectMigration: (name, target, defaultConnect) => defaultConnect(name, { ...target, host: loopbackHost, port }),
        }).then(host => { unexpectedHost = host; return host }),
        error => {
          assert.ok(error instanceof MigrationError, scenario.label)
          assert.equal(error.code, 'migrations.failed', scenario.label)
          assert.match(error.message, scenario.expectedMessage, scenario.label)
          assert.deepEqual(error.cleanupFailures, scenario.expectedCleanup, scenario.label)
          assert.doesNotMatch(error.message, new RegExp(`${rawCanary}|secret-ledger-canary|async_err_tbl|57P01|ECONNRESET`, 'u'), scenario.label)
          return true
        },
      )
    } finally {
      await unexpectedHost?.close()
    }
    assert.deepEqual(loggedOutput, [], scenario.label)
    assert.deepEqual(loggedErrors, scenario.expectedStderr, scenario.label)
    await assert.rejects(fetch(`http://${loopbackHost}:${freePagesPort}/`), error => error?.cause?.code === 'ECONNREFUSED')
  }
})

test('synthetic PG TLS fixture fails unexpected socket errors and closes its listener even on failure', async t => {
  const { pairs } = generateTestPki(t, { dns: `DNS:${upstreamDnsHost}` })
  const [key, cert] = await Promise.all([readFile(pairs.dns.key), readFile(pairs.dns.crt)])
  // Even with expectPeerRefusal enabled, an unexpected TLS protocol error (non-TLS bytes after
  // SSLRequest) must be recorded and fail close() while still closing the listening socket.
  const pgServer = await startSyntheticPgTlsServer(t, { key, cert, expectPeerRefusal: true })
  await new Promise((resolve, reject) => {
    const peer = netConnect(pgServer.port, loopbackHost, () => {
      const sslRequest = Buffer.alloc(8)
      sslRequest.writeInt32BE(8, 0)
      sslRequest.writeInt32BE(80877103, 4)
      peer.write(sslRequest)
    })
    t.after(() => peer.destroy())
    peer.once('data', reply => {
      try {
        assert.equal(reply.toString('utf8'), 'S')
        peer.write('NOT-TLS-RECORD')
      } catch (error) {
        peer.destroy()
        reject(error)
      }
    })
    peer.on('error', error => {
      if (error.code === 'ECONNRESET' || error.code === 'EPIPE') resolve()
      else reject(error)
    })
    peer.once('close', resolve)
  })
  await assert.rejects(pgServer.close(), /unexpected socket errors/u)
  assert.equal(pgServer.server.listening, false)
})

const shutdownErrorCodes = new Set(['ECONNRESET', 'EPIPE', 'ECONNABORTED'])
const privateKeyMarker = ['PRIVATE', 'KEY'].join(' ')
const pemBoundary = (kind, label) => `${'-'.repeat(5)}${kind} ${label}${'-'.repeat(5)}`
const errorCode = error =>
  (typeof error?.code === 'string' && error.code.length > 0
    ? error.code
    : (typeof error?.name === 'string' && error.name.length > 0 ? error.name : 'Error'))

async function readLiveMigrationFixtureEnv(env) {
  const rawPort = env.REFERENCE_MIGRATION_TEST_PORT
  const port = typeof rawPort === 'string' && /^[1-9][0-9]{0,4}$/u.test(rawPort) ? Number(rawPort) : NaN
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new Error('REFERENCE_MIGRATION_TEST_PORT must be a decimal TCP port between 1 and 65535.')
  }
  const caFile = env.REFERENCE_MIGRATION_TEST_CA_FILE
  if (typeof caFile !== 'string' || caFile.length === 0) {
    throw new Error('REFERENCE_MIGRATION_TEST_CA_FILE must be set when REFERENCE_MIGRATION_TEST_PORT is provided.')
  }
  const password = env.REFERENCE_MIGRATION_TEST_PASSWORD
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('REFERENCE_MIGRATION_TEST_PASSWORD must be set when REFERENCE_MIGRATION_TEST_PORT is provided.')
  }
  let caBundle
  try {
    caBundle = await readFile(caFile, 'utf8')
  } catch {
    throw new Error('REFERENCE_MIGRATION_TEST_CA_FILE could not be read.')
  }
  if (!caBundle || caBundle.includes(privateKeyMarker) || !caBundle.includes(pemBoundary('BEGIN', 'CERTIFICATE'))) {
    throw new Error('REFERENCE_MIGRATION_TEST_CA_FILE must contain a public PEM certificate bundle.')
  }
  return { port, caFile, caBundle, password }
}

async function startLoopbackServer(t, label, onConnection, { listenPort = 0, expectedErrorCodes = [] } = {}) {
  const expectedCodes = new Set(expectedErrorCodes)
  const sockets = new Set()
  const stats = { connections: 0, expectedErrors: [], shutdownErrors: [], unexpectedErrors: [] }
  let closing = false
  let closed = false

  const track = socket => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    return socket
  }

  const recordError = (source, error) => {
    const code = errorCode(error)
    if (closing && shutdownErrorCodes.has(code)) stats.shutdownErrors.push(`${source}:${code}`)
    else if (expectedCodes.has(code)) stats.expectedErrors.push(`${source}:${code}`)
    else stats.unexpectedErrors.push(`${source}:${code}`)
  }

  const server = createServer(socket => {
    socket.on('error', error => {
      recordError('client', error)
      if (!socket.destroyed) socket.destroy()
    })
    if (closed || closing) {
      socket.destroy()
      return
    }
    stats.connections += 1
    track(socket)
    onConnection(socket, { track, recordError })
  })

  const close = async () => {
    if (closed) return
    closed = true
    closing = true
    try {
      for (const socket of [...sockets]) socket.destroy()
      if (server.listening) {
        await new Promise(resolve => {
          server.close(error => {
            if (error) stats.unexpectedErrors.push(`close:${errorCode(error)}`)
            resolve()
          })
        })
      }
    } finally {
      sockets.clear()
    }
    if (stats.unexpectedErrors.length > 0) {
      throw new Error(`The ${label} observed unexpected errors (${stats.unexpectedErrors.join(', ')}).`)
    }
  }

  await new Promise((resolve, reject) => {
    const onListenError = error => {
      closed = true
      reject(new Error(`The ${label} could not bind (${errorCode(error)}).`))
    }
    server.once('error', onListenError)
    server.listen(listenPort, loopbackHost, () => {
      server.off('error', onListenError)
      server.on('error', error => recordError('server', error))
      resolve()
    })
  })
  t.after(close)
  const { port } = server.address()
  return { port, stats, server, close }
}

// Transparent loopback TCP forwarder standing in for the connection relay without terminating TLS
// or inspecting PostgreSQL wire bytes.
function startLoopbackTcpForwarder(t, upstreamPort, options = {}) {
  return startLoopbackServer(t, 'loopback TCP forwarder', (clientSocket, { track, recordError }) => {
    const upstreamSocket = track(netConnect({ host: loopbackHost, port: upstreamPort }))
    const teardown = () => {
      if (!clientSocket.destroyed) clientSocket.destroy()
      if (!upstreamSocket.destroyed) upstreamSocket.destroy()
    }
    clientSocket.on('error', teardown)
    upstreamSocket.on('error', error => {
      recordError('upstream', error)
      teardown()
    })
    clientSocket.once('close', hadError => {
      if (hadError || upstreamSocket.connecting) teardown()
      else if (!upstreamSocket.destroyed) upstreamSocket.end()
    })
    upstreamSocket.once('close', hadError => {
      if (hadError) teardown()
      else if (!clientSocket.destroyed) clientSocket.end()
    })
    clientSocket.pipe(upstreamSocket)
    upstreamSocket.pipe(clientSocket)
  }, options)
}

function connectLoopback(t, port) {
  const client = netConnect({ host: loopbackHost, port })
  t.after(() => client.destroy())
  const errors = []
  client.on('error', error => errors.push(errorCode(error)))
  const waitConnected = () => new Promise((resolve, reject) => {
    if (!client.connecting) {
      if (client.destroyed) reject(new Error(`loopback client closed before connect (${errors[0] ?? 'CLOSED'})`))
      else resolve()
      return
    }
    const onError = error => reject(new Error(`loopback client failed before connect (${errorCode(error)})`))
    const onClose = () => reject(new Error(`loopback client closed before connect (${errors[0] ?? 'CLOSED'})`))
    client.once('error', onError)
    client.once('close', onClose)
    client.once('connect', () => {
      client.off('error', onError)
      client.off('close', onClose)
      resolve()
    })
  })
  const closed = new Promise(resolve => client.once('close', resolve))
  return { client, errors, waitConnected, closed }
}

test('loopback TCP forwarder and opt-in migration fixture env parser close cleanly without leaking values', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'reference-live-env-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const caPath = join(dir, 'public-ca.pem')
  const keyPath = join(dir, 'bad-key.pem')
  const missingPath = join(dir, 'missing-ca.pem')
  const syntheticPassword = 'synthetic-fixture-pass-canary'
  await writeFile(caPath, syntheticCaPem, { mode: 0o644 })
  await writeFile(
    keyPath,
    [pemBoundary('BEGIN', privateKeyMarker), 'MIIB', pemBoundary('END', privateKeyMarker), ''].join('\n'),
    { mode: 0o600 },
  )

  const assertValueFreeRejection = async (env, expectedPattern, ...canaries) => {
    await assert.rejects(readLiveMigrationFixtureEnv(env), error => {
      assert.equal(error instanceof Error, true)
      for (const canary of canaries) {
        if (canary) assert.equal(error.message.includes(canary), false, 'env parser rejection leaked raw value')
      }
      assert.equal(expectedPattern.test(error.message), true, 'env parser rejection did not match expected diagnostic')
      return true
    })
  }

  for (const badPort of [undefined, '', '0', '65536', '05432', '5432x', `${loopbackHost}:5432`, `postgresql://${upstreamDnsHost}:5432`]) {
    await assertValueFreeRejection(
      { REFERENCE_MIGRATION_TEST_PORT: badPort, REFERENCE_MIGRATION_TEST_CA_FILE: caPath, REFERENCE_MIGRATION_TEST_PASSWORD: syntheticPassword },
      /REFERENCE_MIGRATION_TEST_PORT must be a decimal TCP port/u,
      badPort, caPath, syntheticPassword,
    )
  }
  await assertValueFreeRejection(
    { REFERENCE_MIGRATION_TEST_PORT: '5432', REFERENCE_MIGRATION_TEST_PASSWORD: syntheticPassword },
    /REFERENCE_MIGRATION_TEST_CA_FILE must be set/u,
    syntheticPassword,
  )
  await assertValueFreeRejection(
    { REFERENCE_MIGRATION_TEST_PORT: '5432', REFERENCE_MIGRATION_TEST_CA_FILE: caPath },
    /REFERENCE_MIGRATION_TEST_PASSWORD must be set/u,
    caPath,
  )
  await assertValueFreeRejection(
    { REFERENCE_MIGRATION_TEST_PORT: '5432', REFERENCE_MIGRATION_TEST_CA_FILE: missingPath, REFERENCE_MIGRATION_TEST_PASSWORD: syntheticPassword },
    /REFERENCE_MIGRATION_TEST_CA_FILE could not be read\./u,
    missingPath, syntheticPassword,
  )
  await assertValueFreeRejection(
    { REFERENCE_MIGRATION_TEST_PORT: '5432', REFERENCE_MIGRATION_TEST_CA_FILE: keyPath, REFERENCE_MIGRATION_TEST_PASSWORD: syntheticPassword },
    /REFERENCE_MIGRATION_TEST_CA_FILE must contain a public PEM certificate bundle\./u,
    keyPath, privateKeyMarker, syntheticPassword,
  )

  const parsed = await readLiveMigrationFixtureEnv({
    REFERENCE_MIGRATION_TEST_PORT: '5432',
    REFERENCE_MIGRATION_TEST_CA_FILE: caPath,
    REFERENCE_MIGRATION_TEST_PASSWORD: syntheticPassword,
  })
  assert.equal(parsed.port, 5432)
  assert.equal(parsed.caBundle === syntheticCaPem, true, 'parsed CA bundle mismatch')
  assert.equal(parsed.password === syntheticPassword, true, 'parsed password mismatch')

  // Multi-file ledgerMigrationBundle retains ascending inventory and hashes cleanly.
  const multi = await ledgerMigrationBundle(t, [
    ['0001_init.sql', 'SELECT 1;\n'],
    ['0002_second.sql', 'SELECT 2;\n'],
  ])
  assert.match(multi.digest, /^[0-9a-f]{64}$/u)

  // Transparent TCP forwarder relays bytes on loopback and closes cleanly even with an active socket.
  const echo = await startLoopbackServer(t, 'loopback echo server', socket => socket.pipe(socket), {
    expectedErrorCodes: [...shutdownErrorCodes],
  })
  const forwarder = await startLoopbackTcpForwarder(t, echo.port)
  const relayConn = connectLoopback(t, forwarder.port)
  const chunks = []
  relayConn.client.on('data', chunk => {
    chunks.push(chunk)
    if (Buffer.concat(chunks).length >= 5) relayConn.client.end()
  })
  await relayConn.waitConnected()
  relayConn.client.write('hello')
  await relayConn.closed
  assert.deepEqual(relayConn.errors, [])
  assert.equal(Buffer.concat(chunks).toString('utf8'), 'hello')
  assert.equal(forwarder.stats.connections, 1)

  // Open socket is torn down cleanly when the forwarder closes; any client error must be an expected shutdown code.
  const openConn = connectLoopback(t, forwarder.port)
  await openConn.waitConnected()
  await forwarder.close()
  await openConn.closed
  assert.equal(openConn.errors.every(code => shutdownErrorCodes.has(code)), true)
  assert.equal(forwarder.server.listening, false)
  await echo.close()
  assert.equal(echo.server.listening, false)

  // Expected unreachable upstream refusal is captured explicitly and closes cleanly.
  const closedUpstream = await reserveClosedPort()
  const failingForwarder = await startLoopbackTcpForwarder(t, closedUpstream, { expectedErrorCodes: ['ECONNREFUSED'] })
  const failingConn = connectLoopback(t, failingForwarder.port)
  await failingConn.closed
  assert.equal(failingConn.errors.every(code => shutdownErrorCodes.has(code)), true)
  assert.equal(failingForwarder.stats.connections, 1)
  assert.deepEqual(failingForwarder.stats.expectedErrors, ['upstream:ECONNREFUSED'])
  await failingForwarder.close()
  assert.equal(failingForwarder.server.listening, false)
})

test('loopback TCP forwarder fails explicitly with value-free diagnostics on listen, server, socket, and close errors', async t => {
  const assertValueFreeCode = (error, expectedCode, ...canaries) => {
    assert.equal(error instanceof Error, true)
    for (const canary of canaries) {
      if (canary) assert.equal(error.message.includes(String(canary)), false, 'diagnostic leaked raw value')
    }
    assert.equal(error.message.includes(expectedCode), true, `expected diagnostic code ${expectedCode}`)
    return true
  }

  // 1. Listen error (EADDRINUSE) rejects with value-free code and leaves no listener.
  {
    const occupied = await startLoopbackServer(t, 'occupied loopback server', socket => socket.end())
    let unexpectedForwarder
    try {
      await assert.rejects(
        startLoopbackTcpForwarder(t, occupied.port, { listenPort: occupied.port })
          .then(fwd => { unexpectedForwarder = fwd; return fwd }),
        error => assertValueFreeCode(error, 'EADDRINUSE', loopbackHost, occupied.port),
      )
    } finally {
      await unexpectedForwarder?.close()
      await occupied.close()
    }
  }

  // 2. Post-listen server error fails close() with value-free code and still closes listener.
  const closedUpstream = await reserveClosedPort()
  {
    const forwarder = await startLoopbackTcpForwarder(t, closedUpstream)
    const rawCanary = 'raw-server-error-canary'
    forwarder.server.emit('error', Object.assign(new Error(`${rawCanary} ${loopbackHost}`), { code: 'EMFILE' }))
    await assert.rejects(forwarder.close(), error => assertValueFreeCode(error, 'server:EMFILE', rawCanary, loopbackHost))
    assert.equal(forwarder.server.listening, false)
  }

  // 3. Unexpected upstream socket error (ECONNREFUSED without allowlist) fails close() explicitly.
  {
    const forwarder = await startLoopbackTcpForwarder(t, closedUpstream)
    const probe = connectLoopback(t, forwarder.port)
    await probe.closed
    assert.equal(probe.errors.every(code => shutdownErrorCodes.has(code)), true)
    await assert.rejects(forwarder.close(), error => assertValueFreeCode(error, 'upstream:ECONNREFUSED', loopbackHost, closedUpstream))
    assert.equal(forwarder.server.listening, false)
  }

  // 4. Unexpected client socket error (real loopback TCP RST without allowlist) fails close() explicitly.
  {
    let markSinkReceived
    let markSinkClosed
    const sinkReceived = new Promise(resolve => { markSinkReceived = resolve })
    const sinkClosed = new Promise(resolve => { markSinkClosed = resolve })
    const sink = await startLoopbackServer(
      t,
      'loopback sink server',
      socket => {
        socket.once('data', () => {
          socket.once('close', markSinkClosed)
          markSinkReceived()
        })
      },
      { expectedErrorCodes: [...shutdownErrorCodes] },
    )
    const forwarder = await startLoopbackTcpForwarder(t, sink.port)
    const rstConn = connectLoopback(t, forwarder.port)
    await rstConn.waitConnected()
    rstConn.client.write('rst-probe')
    await sinkReceived
    rstConn.client.resetAndDestroy()
    await Promise.all([rstConn.closed, sinkClosed])
    assert.equal(rstConn.errors.every(code => shutdownErrorCodes.has(code)), true)
    await assert.rejects(forwarder.close(), error => assertValueFreeCode(error, 'client:ECONNRESET', loopbackHost, forwarder.port))
    assert.equal(forwarder.server.listening, false)
    await sink.close()
  }

  // 5. server.close() callback error fails close() with value-free code while closing the real listener.
  {
    const forwarder = await startLoopbackTcpForwarder(t, closedUpstream)
    const rawCanary = 'raw-close-error-canary'
    const realClose = forwarder.server.close.bind(forwarder.server)
    forwarder.server.close = callback => realClose(() => {
      callback?.(Object.assign(new Error(`${rawCanary} ${loopbackHost}`), { code: 'ERR_SERVER_NOT_RUNNING' }))
    })
    await assert.rejects(forwarder.close(), error => assertValueFreeCode(error, 'close:ERR_SERVER_NOT_RUNNING', rawCanary, loopbackHost))
    assert.equal(forwarder.server.listening, false)
  }

  // 6. During close(), expected shutdown codes are captured without failing, while non-shutdown codes still fail.
  {
    const cleanShutdown = await startLoopbackTcpForwarder(t, closedUpstream)
    const realCloseClean = cleanShutdown.server.close.bind(cleanShutdown.server)
    cleanShutdown.server.close = callback => {
      cleanShutdown.server.emit('error', Object.assign(new Error('raw-shutdown-canary'), { code: 'ECONNRESET' }))
      return realCloseClean(callback)
    }
    await cleanShutdown.close()
    assert.deepEqual(cleanShutdown.stats.shutdownErrors, ['server:ECONNRESET'])
    assert.equal(cleanShutdown.server.listening, false)

    const failingShutdown = await startLoopbackTcpForwarder(t, closedUpstream)
    const rawCanary = 'raw-nonshutdown-canary'
    const realCloseFail = failingShutdown.server.close.bind(failingShutdown.server)
    failingShutdown.server.close = callback => {
      failingShutdown.server.emit('error', Object.assign(new Error(`${rawCanary} ${loopbackHost}`), { code: 'ENETUNREACH' }))
      return realCloseFail(callback)
    }
    await assert.rejects(failingShutdown.close(), error => assertValueFreeCode(error, 'server:ENETUNREACH', rawCanary, loopbackHost))
    assert.equal(failingShutdown.server.listening, false)
  }
})

const caTrustErrorCodes = new Set([
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_UNTRUSTED',
  'CERT_REJECTED',
])

function readLiveClientPackageEnv(env) {
  const clientPackage = env.REFERENCE_CLIENT_PACKAGE
  if (typeof clientPackage !== 'string' || clientPackage.length === 0 || !isAbsolute(clientPackage)) {
    throw new Error('REFERENCE_CLIENT_PACKAGE must be an absolute path to the installed and built TypeScript client package.')
  }
  if (!existsSync(join(clientPackage, 'generate-service.ts'))
    || !existsSync(join(clientPackage, 'package.json'))
    || !existsSync(join(clientPackage, 'node_modules', 'esbuild'))
    || !existsSync(join(clientPackage, 'dist', 'functions', 'index.js'))) {
    throw new Error('REFERENCE_CLIENT_PACKAGE must name an installed and built TypeScript client package.')
  }
  return clientPackage
}

// Fake PostgreSQL peer that replies 'N' to SSLRequest and keeps listening to catch any plaintext
// startup message. Mirrors PostgreSQL ProcessStartupPacket by closing only if a client sends an
// oversized non-startup packet (> 10000 bytes, e.g. a TLS ClientHello record 0x16 0x03).
async function startPgTlsRefusalServer(t) {
  const attempts = []
  const srv = await startLoopbackServer(t, 'PostgreSQL TLS refusal server', socket => {
    let resolveClosed
    const closed = new Promise(resolve => { resolveClosed = resolve })
    const entry = { sslRequested: false, afterChunks: [], clientEnded: false, closed }
    attempts.push(entry)
    let preamble = Buffer.alloc(0)
    const recordAfterN = chunk => {
      if (chunk.length === 0) return
      entry.afterChunks.push(chunk)
      const after = Buffer.concat(entry.afterChunks)
      if (after.length >= 5 && after[0] === 0x16 && after[1] === 0x03 && after.readUInt32BE(0) > 10_000) {
        socket.end()
      }
    }
    socket.on('data', chunk => {
      if (!entry.sslRequested) {
        preamble = Buffer.concat([preamble, chunk])
        if (preamble.length < 8) return
        if (preamble.readInt32BE(0) !== 8 || preamble.readInt32BE(4) !== 80877103) {
          entry.afterChunks.push(preamble)
          socket.end()
          return
        }
        entry.sslRequested = true
        const trailing = preamble.subarray(8)
        preamble = Buffer.alloc(0)
        socket.write('N')
        recordAfterN(trailing)
        return
      }
      recordAfterN(chunk)
    })
    socket.once('end', () => { entry.clientEnded = true })
    socket.once('close', () => { resolveClosed() })
  }, { expectedErrorCodes: [...shutdownErrorCodes] })
  return { ...srv, attempts }
}

// Compile the real generated binding around a focused handler that exercises both maintained
// drivers with ctx.connections.ledger as their single, unmodified argument.
async function buildDriverProbeFunction(t, clientPackage) {
  const dir = await mkdtemp(join(tmpdir(), 'reference-driver-probe-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const pgDriverUrl = import.meta.resolve('pg')
  const postgresDriverUrl = import.meta.resolve('postgres')
  const { generatePreviewFunctionBinding } = await import(pathToFileURL(join(clientPackage, 'generate-service.ts')).href)
  const { build } = createRequire(join(clientPackage, 'package.json'))('esbuild')
  const binding = generatePreviewFunctionBinding({
    registers: {},
    functions: {
      'probe-drivers': {
        page: false,
        products: {},
        secrets: [],
        connections: [{ name: 'ledger', kind: 'postgres' }],
      },
    },
  })
  const handler = `async (request, ctx) => {
    const driver = new URL(request.url).searchParams.get('driver')
    const conn = ctx.connections.ledger
    const sslObj = conn.ssl
    const frozen = Object.isFrozen(ctx.connections)
      && Object.isFrozen(conn)
      && Object.isFrozen(sslObj)
      && Object.isFrozen(sslObj.checkServerIdentity)
    const shape = {
      frozen,
      connKeys: Object.keys(conn).sort(),
      sslKeys: Object.keys(sslObj).sort(),
      rejectUnauthorized: sslObj.rejectUnauthorized,
      hasCa: Object.hasOwn(sslObj, 'ca'),
      hasServername: Object.hasOwn(sslObj, 'servername'),
      servername: sslObj.servername ?? null,
    }
    const withTimeout = (promise, ms) => {
      let timer
      return Promise.race([
        promise,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(Object.assign(new Error('driver timeout'), { code: 'TEST_DRIVER_TIMEOUT' })), ms)
        }),
      ]).finally(() => clearTimeout(timer))
    }
    const extractCode = error => {
      if (typeof error?.code === 'string' && error.code.length > 0) return error.code
      if (typeof error?.cause?.code === 'string' && error.cause.code.length > 0) return error.cause.code
      return null
    }
    const classifyFailure = error => {
      const code = extractCode(error)
      const message = typeof error?.message === 'string' ? error.message : ''
      const tlsRefused = /does not support SSL|disconnected before secure TLS connection/u.test(message)
        || code === 'ERR_SSL_WRONG_VERSION_NUMBER'
      return {
        ok: false,
        ssl: false,
        code,
        name: typeof error?.name === 'string' && error.name.length > 0 ? error.name : 'Error',
        tlsRefused,
      }
    }
    let poolErrorCode = null
    let closeErrorCode = null
    let outcome
    if (driver === 'pg') {
      const pool = new pg.Pool(conn)
      pool.on('error', err => { poolErrorCode ??= extractCode(err) ?? 'POOL_ERROR' })
      try {
        const result = await withTimeout(
          pool.query('SELECT COALESCE((SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid()), false) AS ssl'),
          10_000,
        )
        outcome = { ok: true, ssl: result.rows?.[0]?.ssl === true, code: null, name: null, tlsRefused: false }
      } catch (error) {
        outcome = classifyFailure(error)
      } finally {
        try {
          await withTimeout(pool.end(), 3_000)
        } catch (error) {
          closeErrorCode = extractCode(error) ?? 'CLOSE_ERROR'
        }
      }
    } else if (driver === 'postgres') {
      const sql = postgres(conn)
      try {
        const rows = await withTimeout(
          sql\`SELECT COALESCE((SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid()), false) AS ssl\`,
          10_000,
        )
        outcome = { ok: true, ssl: rows?.[0]?.ssl === true, code: null, name: null, tlsRefused: false }
      } catch (error) {
        outcome = classifyFailure(error)
      } finally {
        try {
          await withTimeout(sql.end({ timeout: outcome?.ok ? 2 : 0 }), 3_000)
        } catch (error) {
          closeErrorCode = extractCode(error) ?? 'CLOSE_ERROR'
        }
      }
    } else {
      throw new TypeError('unsupported driver')
    }
    return Response.json({ ...shape, ...outcome, poolErrorCode, closeErrorCode })
  }`
  const outfile = join(dir, 'probe-drivers.mjs')
  await build({
    stdin: {
      contents: [
        `import pg from ${JSON.stringify(pgDriverUrl)}`,
        `import postgres from ${JSON.stringify(postgresDriverUrl)}`,
        binding,
        `export default defineFunction('probe-drivers', ${handler})`,
      ].join('\n'),
      loader: 'ts',
      resolveDir: clientPackage,
    },
    bundle: true,
    platform: 'node',
    target: 'node24',
    format: 'esm',
    external: [pgDriverUrl, postgresDriverUrl],
    outfile,
  })
  return (await import(pathToFileURL(outfile).href)).default
}

async function captureDeployedLedgerHostCall(t, { serverName, caBundle, password }) {
  const manifest = manifestFor(['register-business'])
  manifest.connections = { ledger: { kind: 'postgres' } }
  manifest.functions[0].connections = [{ name: 'ledger', kind: 'postgres' }]
  const root = await fixture(t, { manifest })
  const { connectionsDir, secretsDir } = await mountConnectionSet(t, {
    ledger: { kind: 'postgres', serverName, password, ...(caBundle !== undefined && { caBundle }) },
  })
  const { host } = await start(t, root, { connectionsDir, secretsDir })
  let given
  try {
    const response = await post(host.functionsOrigin)
    await response.arrayBuffer()
    assert.equal(response.status, 200)
    assert.equal(globalThis.referenceHosts.length, 1)
    ;[given] = globalThis.referenceHosts
  } finally {
    await host.close()
  }
  const { ledger } = given.connections
  assert.equal(Object.isFrozen(given.connections) && Object.isFrozen(ledger) && Object.isFrozen(ledger.tls), true)
  assert.equal(ledger.kind, 'postgres')
  assert.equal(ledger.host, 'connection-ledger')
  assert.equal(ledger.port, 15432)
  assert.equal(ledger.database, 'ledger_db')
  assert.equal(ledger.user, 'user_ledger')
  assert.equal(ledger.password === password, true, 'deployed host postgres password mismatch')
  assert.equal(ledger.tls.serverName === serverName, true, 'deployed host postgres serverName mismatch')
  assert.equal(Object.hasOwn(ledger.tls, 'ca'), caBundle !== undefined)
  return given
}

async function invokeDriverProbe(probeModule, deployedHostCall, relayPort, driver) {
  const relayHostCall = Object.freeze({
    ...deployedHostCall,
    connections: Object.freeze({
      ledger: Object.freeze({
        ...deployedHostCall.connections.ledger,
        host: loopbackHost,
        port: relayPort,
      }),
    }),
  })
  const request = new Request(`${publicOrigin}/api/functions/probe-drivers?driver=${driver}`, {
    method: 'POST',
    headers: {
      'registry-call-id': 'b'.repeat(32),
      'registry-call-timeout': '15000',
      'registry-call-caller': coordinatorHeader,
    },
  })
  const response = await probeModule.handle(request, relayHostCall)
  assert.equal(response.status, 200, `${driver}: probe binding returned unexpected status ${response.status}`)
  return response.json()
}

function assertBindingConnectionShape(result, label, { expectCa, expectedServername }) {
  assert.equal(result.frozen, true, `${label}: ctx.connections.ledger and ssl must be frozen`)
  assert.deepEqual(result.connKeys, ['database', 'host', 'password', 'port', 'ssl', 'user'], `${label}: exact 6 members`)
  assert.equal(result.rejectUnauthorized, true, `${label}: rejectUnauthorized must be true`)
  assert.equal(result.hasCa, expectCa, `${label}: ssl.ca presence mismatch`)
  assert.equal(result.hasServername, expectedServername !== null, `${label}: ssl.servername presence mismatch`)
  assert.equal(result.servername, expectedServername, `${label}: ssl.servername value mismatch`)
  const expectedSslKeys = [
    ...(expectCa ? ['ca'] : []),
    'checkServerIdentity',
    'rejectUnauthorized',
    ...(expectedServername !== null ? ['servername'] : []),
  ].sort()
  assert.deepEqual(result.sslKeys, expectedSslKeys, `${label}: ssl keys mismatch`)
  assert.equal(result.poolErrorCode, null, `${label}: unexpected async pool error (${result.poolErrorCode})`)
  assert.equal(result.closeErrorCode, null, `${label}: unexpected driver close error (${result.closeErrorCode})`)
}

async function assertDriversRefusePlaintextDowngrade(t, probeModule, deployedHostCall, password) {
  const refusalServer = await startPgTlsRefusalServer(t)
  const refusalForwarder = await startLoopbackTcpForwarder(t, refusalServer.port, {
    expectedErrorCodes: [...shutdownErrorCodes],
  })
  try {
    for (const driver of ['pg', 'postgres']) {
      const label = `${driver} TLS refusal N`
      const beforeConn = refusalForwarder.stats.connections
      const beforeAttempts = refusalServer.attempts.length
      const result = await invokeDriverProbe(probeModule, deployedHostCall, refusalForwarder.port, driver)
      assert.equal(refusalForwarder.stats.connections, beforeConn + 1, `${label}: must traverse relay`)
      assert.equal(refusalServer.attempts.length, beforeAttempts + 1, `${label}: must reach refusal peer`)
      const attempt = refusalServer.attempts[beforeAttempts]
      let timer
      await Promise.race([
        attempt.closed,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error(`${label}: refusal peer socket did not close in time`)), 30_000)
        }),
      ]).finally(() => clearTimeout(timer))
      assertBindingConnectionShape(result, label, { expectCa: true, expectedServername: upstreamDnsHost })
      assert.equal(result.ok, false, `${label}: driver must refuse server replying N`)
      assert.equal(result.tlsRefused, true, `${label}: expected TLS refusal error (${result.code ?? result.name})`)
      assert.equal(attempt.sslRequested, true, `${label}: driver must send SSLRequest first`)
      const afterN = Buffer.concat(attempt.afterChunks)
      const hasPgStartupProto = afterN.length >= 8 && afterN.readInt32BE(4) === 196608
      assert.equal(hasPgStartupProto, false, `${label}: driver must not send plaintext PostgreSQL StartupMessage after N`)
      assert.equal(afterN.includes('user_ledger'), false, `${label}: user leaked in plaintext after N`)
      assert.equal(afterN.includes('ledger_db'), false, `${label}: database leaked in plaintext after N`)
      assert.equal(afterN.includes(password), false, `${label}: password leaked in plaintext after N`)
      if (driver === 'pg') {
        assert.equal(afterN.length, 0, `${label}: pg must send zero bytes after N`)
        assert.equal(attempt.clientEnded, true, `${label}: pg must close socket after N`)
      } else {
        assert.equal(
          afterN.length === 0 || (afterN.length >= 5 && afterN[0] === 0x16 && afterN[1] === 0x03),
          true,
          `${label}: postgres.js must send no plaintext startup bytes after N`,
        )
      }
    }
  } finally {
    await refusalForwarder.close()
    await refusalServer.close()
  }
  assert.equal(refusalForwarder.server.listening, false)
  assert.equal(refusalServer.server.listening, false)
}

async function assertDriversRefuseInvalidTls(t, { probeModule, forwarder, caBundle, password }) {
  // Wrong DNS name and wrong IP SAN refuse with exact hostname/IP altname mismatch on both drivers.
  for (const [caseLabel, serverName, expectedServername] of [
    ['wrong DNS name', 'other.example.test', 'other.example.test'],
    ['wrong IP SAN', otherAllowedIpv4, null],
  ]) {
    const deployedHostCall = await captureDeployedLedgerHostCall(t, {
      serverName, caBundle, password,
    })
    for (const driver of ['pg', 'postgres']) {
      const label = `${driver} ${caseLabel}`
      const before = forwarder.stats.connections
      const result = await invokeDriverProbe(probeModule, deployedHostCall, forwarder.port, driver)
      assert.equal(forwarder.stats.connections, before + 1, `${label}: must traverse relay`)
      assertBindingConnectionShape(result, label, { expectCa: true, expectedServername })
      assert.equal(result.ok, false, `${label}: must refuse mismatched certificate identity`)
      assert.equal(result.code, 'ERR_TLS_CERT_ALTNAME_INVALID', `${label}: expected exact altname mismatch (${result.code ?? result.name})`)
    }
  }
  // Omitted CA refuses with an explicit CA trust error on both drivers.
  const noCaHostCall = await captureDeployedLedgerHostCall(t, {
    serverName: upstreamDnsHost, caBundle: undefined, password,
  })
  for (const driver of ['pg', 'postgres']) {
    const label = `${driver} omitted CA`
    const before = forwarder.stats.connections
    const result = await invokeDriverProbe(probeModule, noCaHostCall, forwarder.port, driver)
    assert.equal(forwarder.stats.connections, before + 1, `${label}: must traverse relay`)
    assertBindingConnectionShape(result, label, { expectCa: false, expectedServername: upstreamDnsHost })
    assert.equal(result.ok, false, `${label}: must refuse untrusted private CA`)
    assert.equal(caTrustErrorCodes.has(result.code), true, `${label}: expected CA trust error (${result.code ?? result.name})`)
  }
}

test('opt-in client package env parser fails closed with value-free diagnostics', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'reference-client-pkg-env-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const missingDir = join(dir, 'missing-client-pkg')
  const partialDir = join(dir, 'partial-client-pkg')
  const validDir = join(dir, 'valid-client-pkg')
  await mkdir(partialDir)
  await writeFile(join(partialDir, 'package.json'), '{}')
  await mkdir(join(validDir, 'node_modules', 'esbuild'), { recursive: true })
  await mkdir(join(validDir, 'dist', 'functions'), { recursive: true })
  await writeFile(join(validDir, 'package.json'), '{}')
  await writeFile(join(validDir, 'generate-service.ts'), '')
  await writeFile(join(validDir, 'dist', 'functions', 'index.js'), '')

  const assertValueFree = (env, expectedPattern, canary) => {
    assert.throws(() => readLiveClientPackageEnv(env), error => {
      assert.equal(error instanceof Error, true)
      if (canary) assert.equal(error.message.includes(canary), false, 'client package env error leaked raw path')
      assert.equal(expectedPattern.test(error.message), true, 'unexpected client package env diagnostic')
      return true
    })
  }
  assertValueFree({}, /REFERENCE_CLIENT_PACKAGE must be an absolute path/u)
  assertValueFree({ REFERENCE_CLIENT_PACKAGE: '' }, /REFERENCE_CLIENT_PACKAGE must be an absolute path/u)
  assertValueFree({ REFERENCE_CLIENT_PACKAGE: 'relative/client-canary' }, /REFERENCE_CLIENT_PACKAGE must be an absolute path/u, 'relative/client-canary')
  assertValueFree({ REFERENCE_CLIENT_PACKAGE: missingDir }, /REFERENCE_CLIENT_PACKAGE must name an installed and built TypeScript client package\./u, missingDir)
  assertValueFree({ REFERENCE_CLIENT_PACKAGE: partialDir }, /REFERENCE_CLIENT_PACKAGE must name an installed and built TypeScript client package\./u, partialDir)
  assert.equal(readLiveClientPackageEnv({ REFERENCE_CLIENT_PACKAGE: validDir }), validDir)
})

test(
  'binding-built pg and postgres TLS refusal proofs fail closed offline',
  { skip: !process.env.REFERENCE_CLIENT_PACKAGE ? 'REFERENCE_CLIENT_PACKAGE is not set' : false },
  async t => {
    const clientPackage = readLiveClientPackageEnv(process.env)
    const probeModule = await buildDriverProbeFunction(t, clientPackage)
    const syntheticPassword = 'synthetic-offline-driver-pass'
    const { caPem, pairs } = generateTestPki(t, { both: `DNS:${upstreamDnsHost},IP:${allowedIpv4}` })
    const [caBundle, key, cert] = await Promise.all([
      readFile(caPem, 'utf8'),
      readFile(pairs.both.key),
      readFile(pairs.both.crt),
    ])
    const syntheticPg = await startSyntheticPgTlsServer(t, { key, cert, expectPeerRefusal: true })
    const forwarder = await startLoopbackTcpForwarder(t, syntheticPg.port, {
      expectedErrorCodes: [...shutdownErrorCodes],
    })
    try {
      await assertDriversRefuseInvalidTls(t, { probeModule, forwarder, caBundle, password: syntheticPassword })
      // Fake PostgreSQL TLS refusal 'N' never receives plaintext startup bytes from either driver.
      const validDnsHostCall = await captureDeployedLedgerHostCall(t, {
        serverName: upstreamDnsHost, caBundle, password: syntheticPassword,
      })
      await assertDriversRefusePlaintextDowngrade(t, probeModule, validDnsHostCall, syntheticPassword)
    } finally {
      await forwarder.close()
      await syntheticPg.close()
    }
    assert.equal(forwarder.server.listening, false)
    assert.equal(syntheticPg.server.listening, false)
  },
)

if (Object.hasOwn(process.env, 'REFERENCE_MIGRATION_TEST_PORT') && process.env.REFERENCE_MIGRATION_TEST_PORT !== '') {
  test('live PostgreSQL migration verifies TLS over TCP forwarder for DNS and IP SAN and skips applied SQL on restart', async t => {
    const { port: upstreamPort, caFile, caBundle, password } = await readLiveMigrationFixtureEnv(process.env)
    const forwarder = await startLoopbackTcpForwarder(t, upstreamPort, { expectedErrorCodes: [...shutdownErrorCodes] })

    // Non-idempotent migrations that also require an active PostgreSQL TLS session via pg_stat_ssl.
    const sql1 = [
      'CREATE TABLE public.live_migration_runs (',
      '  step integer PRIMARY KEY,',
      '  transport_tls boolean NOT NULL CHECK (transport_tls)',
      ');',
      'INSERT INTO public.live_migration_runs (step, transport_tls)',
      'SELECT 1, COALESCE((SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid()), false);',
      '',
    ].join('\n')
    const sql2 = [
      'INSERT INTO public.live_migration_runs (step, transport_tls)',
      'SELECT 2,',
      '  COALESCE((SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid()), false)',
      "  AND (SELECT count(*) FROM public.registry_migrations WHERE version = 1 AND name = '0001_init.sql') = 1",
      '  AND (SELECT count(*) FROM public.live_migration_runs WHERE step = 1 AND transport_tls) = 1;',
      '',
    ].join('\n')

    const bundleV1 = await ledgerMigrationBundle(t, sql1)
    const bundleV2 = await ledgerMigrationBundle(t, [
      ['0001_init.sql', sql1],
      ['0002_ip_san.sql', sql2],
    ])
    const bundleV2Changed = await ledgerMigrationBundle(t, [
      ['0001_init.sql', sql1],
      ['0002_ip_san.sql', sql2 + '-- drift\n'],
    ])

    const startAgainstForwarder = (bundle, connectionsDir, secretsDir, expectedServerName) => startHost(
      bundle.root,
      bundle.digest,
      {
        pagesPort: 0,
        publicOrigin,
        connectionsDir,
        secretsDir,
        connectMigration(name, target, defaultConnect) {
          assert.equal(name, 'ledger')
          assert.equal(target.host, 'connection-ledger')
          assert.equal(target.port, 15432)
          assert.equal(target.database, 'ledger_db')
          assert.equal(target.user, 'user_ledger')
          assert.equal(target.serverName === expectedServerName, true, 'unexpected migration target serverName')
          return defaultConnect(name, { ...target, host: loopbackHost, port: forwarder.port })
        },
      },
    )

    const assertValueFree = (message, label) => {
      assert.equal(message.includes(password), false, `${label}: message must not contain password`)
      assert.equal(message.includes(caFile), false, `${label}: message must not contain CA file path`)
      assert.equal(message.includes('BEGIN CERTIFICATE'), false, `${label}: message must not contain CA contents`)
      assert.equal(message.includes(loopbackHost), false, `${label}: message must not contain loopback address`)
      assert.equal(message.includes('live_migration_runs'), false, `${label}: message must not contain SQL`)
      assert.equal(message.includes('ERR_TLS'), false, `${label}: message must not contain raw TLS code`)
    }

    const expectStartRejection = async (label, bundle, { connectionsDir, secretsDir }, serverName, verifyError) => {
      const before = forwarder.stats.connections
      let unexpectedHost
      try {
        await assert.rejects(
          startAgainstForwarder(bundle, connectionsDir, secretsDir, serverName)
            .then(host => { unexpectedHost = host; return host }),
          error => {
            assert.equal(error instanceof MigrationError, true, `${label}: expected MigrationError (${errorCode(error)})`)
            assertValueFree(error.message, label)
            verifyError(error)
            return true
          },
        )
      } finally {
        await unexpectedHost?.close()
      }
      assert.equal(forwarder.stats.connections, before + 1, `${label}: must traverse forwarder`)
    }

    const expectStartSuccess = async (label, bundle, { connectionsDir, secretsDir }, serverName, expectedLog) => {
      const logged = []
      const logMock = t.mock.method(console, 'log', line => logged.push(line))
      const before = forwarder.stats.connections
      let host
      try {
        try {
          host = await startAgainstForwarder(bundle, connectionsDir, secretsDir, serverName)
        } catch (error) {
          if (error instanceof MigrationError) {
            assertValueFree(error.message, label)
            throw new Error(`${label}: unexpected migration refusal (${error.code})`)
          }
          throw new Error(`${label}: unexpected host startup failure (${errorCode(error)})`)
        }
        assert.equal(forwarder.stats.connections, before + 1, `${label}: must traverse forwarder`)
        for (const line of logged) assertValueFree(line, label)
        assert.equal(logged.length, 1, `${label}: expected one migration log line`)
        assert.equal(logged[0] === expectedLog, true, `${label}: unexpected migration log line`)
        assert.equal((await fetch(host.pagesOrigin)).status, 200, `${label}: pages listener must answer 200`)
      } finally {
        logMock.mock.restore()
        await host?.close()
      }
    }

    // 1. Missing CA (no caBundleFile) vs configured caBundleFile (wrong CA, wrong DNS/IPv4 SAN)
    //    reject with exact typed refusals before applying SQL.
    const { caPem: wrongCaPem } = generateTestPki(t, {})
    const wrongCaBundle = await readFile(wrongCaPem, 'utf8')
    for (const [label, serverName, ca, expectedMessage] of [
      ['missing CA', upstreamDnsHost, undefined, expectedUntrustedWithoutCaMessage],
      ['wrong private CA', upstreamDnsHost, wrongCaBundle, expectedUntrustedWithCaMessage],
      ['wrong DNS name', 'other.example.test', caBundle, expectedUntrustedWithCaMessage],
      ['wrong IPv4 SAN', otherAllowedIpv4, caBundle, expectedUntrustedWithCaMessage],
    ]) {
      const mount = await mountConnectionSet(t, {
        ledger: { kind: 'postgres', serverName, password, ...(ca !== undefined && { caBundle: ca }) },
      })
      await expectStartRejection(label, bundleV1, mount, serverName, error => {
        assertUntrustedCertificateError(error, {
          label,
          expectedMessage,
          connectionsDir: mount.connectionsDir,
          secretsDir: mount.secretsDir,
          serverName,
        })
      })
    }

    // 2. Right CA and DNS name apply the first non-idempotent migration over verified TLS.
    const dnsMount = await mountConnectionSet(t, {
      ledger: { kind: 'postgres', serverName: upstreamDnsHost, caBundle, password },
    })
    await expectStartSuccess(
      'DNS apply',
      bundleV1,
      dnsMount,
      upstreamDnsHost,
      'Connection ledger: migrations at version 0001, 1 applied now.',
    )

    // 3. Right CA and IPv4 SAN apply the second non-idempotent migration, verifying v1 ledger state and TLS.
    const ipv4Mount = await mountConnectionSet(t, {
      ledger: { kind: 'postgres', serverName: allowedIpv4, caBundle, password },
    })
    await expectStartSuccess(
      'IPv4 SAN apply',
      bundleV2,
      ipv4Mount,
      allowedIpv4,
      'Connection ledger: migrations at version 0002, 1 applied now.',
    )

    // 4. Unchanged restart skips both already-applied non-idempotent migrations.
    await expectStartSuccess(
      'unchanged restart',
      bundleV2,
      dnsMount,
      upstreamDnsHost,
      'Connection ledger: migrations at version 0002, 0 applied now.',
    )

    // 5. Read-only ledger check confirms version 2 is persisted with its SHA-256 in public.registry_migrations.
    await expectStartRejection('changed v2 ledger check', bundleV2Changed, ipv4Mount, allowedIpv4, error => {
      assert.equal(error.code, 'migrations.changed', 'changed v2 ledger check')
      assert.equal(error.connection, 'ledger', 'changed v2 ledger check')
      assert.equal(error.file, '0002_ip_san.sql', 'changed v2 ledger check')
      assert.equal(error.version, 2, 'changed v2 ledger check')
    })

    await forwarder.close()
    assert.equal(forwarder.server.listening, false)
  })

  test('live PostgreSQL drivers verify frozen binding-built TLS connections over relay with pg and postgres', async t => {
    const { port: upstreamPort, caBundle, password } = await readLiveMigrationFixtureEnv(process.env)
    const clientPackage = readLiveClientPackageEnv(process.env)
    const forwarder = await startLoopbackTcpForwarder(t, upstreamPort, {
      expectedErrorCodes: [...shutdownErrorCodes],
    })
    try {
      const probeModule = await buildDriverProbeFunction(t, clientPackage)

      // 1-2. Valid DNS name and IP SAN (no SNI) with private CA connect over verified TLS (pg_stat_ssl = true) on both drivers.
      let dnsHostCall
      for (const [caseLabel, serverName, expectedServername] of [
        ['valid DNS with private CA', upstreamDnsHost, upstreamDnsHost],
        ['valid IP SAN with private CA', allowedIpv4, null],
      ]) {
        const deployedHostCall = await captureDeployedLedgerHostCall(t, {
          serverName, caBundle, password,
        })
        if (serverName === upstreamDnsHost) dnsHostCall = deployedHostCall
        for (const driver of ['pg', 'postgres']) {
          const label = `${driver} ${caseLabel}`
          const before = forwarder.stats.connections
          const result = await invokeDriverProbe(probeModule, deployedHostCall, forwarder.port, driver)
          assert.equal(forwarder.stats.connections, before + 1, `${label}: must traverse relay`)
          assertBindingConnectionShape(result, label, { expectCa: true, expectedServername })
          assert.equal(result.ok, true, `${label}: expected verified TLS connection (${result.code ?? result.name})`)
          assert.equal(result.ssl, true, `${label}: pg_stat_ssl must report encrypted session`)
        }
      }

      // 3-4. Wrong certificate name (DNS and IP SAN) and omitted CA refuse on both drivers.
      await assertDriversRefuseInvalidTls(t, { probeModule, forwarder, caBundle, password })

      // 5. Fake PostgreSQL server replying 'N' to SSLRequest receives no plaintext startup bytes from either driver.
      await assertDriversRefusePlaintextDowngrade(t, probeModule, dnsHostCall, password)
    } finally {
      await forwarder.close()
    }
    assert.equal(forwarder.server.listening, false)
  })
}

// The service store: a declared store, its mount under names no connection can take, and the
// host side of ctx.store, given only to the functions that list a collection.
function storeManifest() {
  const manifest = manifestFor(['register-business', 'check-business'])
  manifest.store = { collections: ['leases', 'cursors'] }
  manifest.functions[0].store = ['leases']
  return manifest
}

const storePassword = 'store p@ss:%/#? canary'
const storeUntrustedWithoutCaMessage =
  "The service store: the database certificate is not valid for the mapped host or not issued by a trusted authority. Set the store's CA bundle to the database's CA, or fix the certificate."
const storeUnreachableMessage =
  'The service store: the host could not reach the database through its relay. Check that the relay and the database are running.'

async function mountedStore(t, { caBundle } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'reference-store-'))
  t.after(() => rm(directory, { recursive: true }))
  const connectionsDir = join(directory, 'connections')
  const secretsDir = join(directory, 'secrets')
  await mkdir(connectionsDir)
  await mkdir(secretsDir)
  const caBundleFile = join(secretsDir, 'service-store-ca.pem')
  await writeFile(join(connectionsDir, 'service-store'), JSON.stringify({
    kind: 'postgres', host: 'service-store', port: 15432, database: 'store_db', serverName: upstreamDnsHost,
    ...(caBundle !== undefined && { caBundleFile }),
  }))
  await writeFile(join(secretsDir, 'service-store'), JSON.stringify({ user: 'store_user', password: storePassword }), { mode: 0o600 })
  if (caBundle !== undefined) await writeFile(caBundleFile, caBundle, { mode: 0o644 })
  return { connectionsDir, secretsDir, caBundleFile }
}

// A fake pg pool for the store: records each statement, answers through respond, and counts ends.
class StorePool {
  constructor(respond = () => ({ rows: [], rowCount: 0 })) {
    this.respond = respond
    this.queries = []
    this.listeners = new Map()
    this.ended = 0
  }

  answer(text, values) {
    this.queries.push({ text, values })
    try {
      return Promise.resolve(this.respond(text, values))
    } catch (error) {
      return Promise.reject(error)
    }
  }

  query(text, values) {
    return this.answer(text, values)
  }

  async connect() {
    return { query: (text, values) => this.answer(text, values), release: () => {} }
  }

  on(event, listener) {
    this.listeners.set(event, listener)
    return this
  }

  async end() {
    this.ended += 1
  }
}

const storeStatements = pool => pool.queries.map(({ text }) => text.split('\n')[0])
const isSweep = text => text.startsWith('DELETE FROM public.registry_store WHERE (collection, key) IN (')
const settle = async () => {
  for (let turn = 0; turn < 5; turn += 1) await new Promise(resolve => setImmediate(resolve))
}

test('the host refuses malformed store declarations and per-function store references', async t => {
  await bundleDigest(await fixture(t, { manifest: storeManifest() }))
  for (const edit of [
    manifest => { manifest.store = [] },
    manifest => { manifest.store = {} },
    manifest => { manifest.store = { collections: [] } },
    manifest => { manifest.store = { collections: 'leases' } },
    manifest => { manifest.store.extra = true },
    manifest => { manifest.store.collections.push('Leases') },
    manifest => { manifest.store.collections.push('leases-') },
    manifest => { manifest.store.collections.push('a'.repeat(31)) },
    manifest => { manifest.store.collections.push('leases') },
    manifest => { manifest.functions[0].store = 'leases' },
    manifest => { manifest.functions[0].store = ['unknown'] },
    manifest => { manifest.functions[0].store = ['leases', 'leases'] },
    manifest => { manifest.functions[0].store = [7] },
    manifest => { delete manifest.store },
  ]) {
    const manifest = storeManifest()
    edit(manifest)
    await assert.rejects(bundleDigest(await fixture(t, { manifest })), /Use a preview bundle/, JSON.stringify(manifest.store))
  }
})

test('a declared store reserves the secret name service-store for every function', async t => {
  for (const index of [0, 1]) {
    const manifest = storeManifest()
    manifest.functions[index].secrets.push('service-store')
    await assert.rejects(bundleDigest(await fixture(t, { manifest })), /Use a preview bundle/, `function ${index}`)
  }
  const unrelated = storeManifest()
  unrelated.functions[1].secrets.push('service-stores', 'store')
  await bundleDigest(await fixture(t, { manifest: unrelated }))
  const withoutStore = manifestFor(['register-business'])
  withoutStore.functions[0].secrets.push('service-store')
  await bundleDigest(await fixture(t, { manifest: withoutStore }))
})

test('a declared store needs a valid mapping, credential and CA bundle under its own names before the host listens', async t => {
  const root = await fixture(t, { manifest: storeManifest() })
  const { connectionsDir, secretsDir, caBundleFile } = await mountedStore(t)
  const pools = []
  const options = {
    connectionsDir, secretsDir,
    connectStore() {
      const pool = new StorePool()
      pools.push(pool)
      return pool
    },
  }
  const refused = (message, ...canaries) => assert.rejects(start(t, root, options), error => {
    assert.equal(error.message, message)
    assert.equal(error.message.includes(secretsDir), false)
    for (const canary of canaries) assert.equal(error.message.includes(canary), false, canary)
    return true
  })
  const mappingPath = join(connectionsDir, 'service-store')
  const credentialPath = join(secretsDir, 'service-store')
  const valid = JSON.parse(await readFile(mappingPath, 'utf8'))
  const mappingMessage = 'The service store is missing a valid mapping file.'

  await rm(mappingPath)
  await refused(mappingMessage)
  // A mapping named as a connection's is not the store's.
  await writeFile(mappingPath + '.json', JSON.stringify(valid))
  await refused(mappingMessage)
  const withoutDatabase = { ...valid }
  delete withoutDatabase.database
  for (const mapping of [
    withoutDatabase,
    { ...valid, kind: 'tcp' },
    { kind: 'tcp', host: 'service-store', port: 15432 },
    { ...valid, rejectUnauthorized: false },
    { ...valid, sslmode: 'disable' },
    { ...valid, host: '127.0.0.1' },
    { ...valid, serverName: 'canary value' },
    { ...valid, caBundleFile: join(secretsDir, 'connection-service-store-ca.pem') },
    { ...valid, caBundleFile: credentialPath },
  ]) {
    await writeFile(mappingPath, JSON.stringify(mapping))
    await refused(mappingMessage, 'canary value')
  }

  await writeFile(mappingPath, JSON.stringify(valid))
  await chmod(credentialPath, 0o644)
  await refused('The service store is missing a valid credential file.')
  await chmod(credentialPath, 0o600)
  await writeFile(credentialPath, '{"user":"store_user","password":"private-canary","extra":1}')
  await refused('The service store is missing a valid credential file.', 'private-canary')
  await writeFile(credentialPath, JSON.stringify({ user: 'store_user', password: storePassword }))

  await writeFile(mappingPath, JSON.stringify({ ...valid, caBundleFile }))
  await refused('The service store is missing a valid CA bundle file.')
  await writeFile(caBundleFile, 'canary-non-pem-ca-bytes\n', { mode: 0o644 })
  await refused('The service store is missing a valid CA bundle file.', 'canary-non-pem-ca-bytes')

  await assert.rejects(start(t, root, { ...options, connectionsDir: 'relative' }), /Use an absolute function connections directory/)
  await assert.rejects(start(t, root, { ...options, secretsDir: 'relative' }), /Use an absolute function secrets directory/)
  assert.equal(pools.length, 0)
})

test('the host opens the store before serving and gives ctx.store only to the functions that list a collection', async t => {
  const manifest = storeManifest()
  manifest.connections = { 'service-store': { kind: 'postgres' } }
  manifest.functions[1].connections = [{ name: 'service-store', kind: 'postgres' }]
  const root = await fixture(t, { manifest })
  const { connectionsDir, secretsDir } = await mountedStore(t)
  // A connection named service-store mounts beside the store, under the names of a connection.
  await writeFile(join(connectionsDir, 'service-store.json'), JSON.stringify({
    kind: 'postgres', host: 'connection-service-store', port: 15432, database: 'connection_db', serverName: upstreamDnsHost,
  }))
  await writeFile(join(secretsDir, 'connection-service-store'), JSON.stringify({ user: 'connection_user', password: 'connection-canary' }), { mode: 0o600 })
  const pool = new StorePool(text => text.startsWith('SELECT value::text')
    ? { rows: [{ value: '{"holder":"a"}', version: '7', expires_at: null }], rowCount: 1 }
    : { rows: [], rowCount: 0 })
  const targets = []
  const logged = []
  t.mock.method(console, 'log', line => logged.push(line))
  const { host } = await start(t, root, {
    connectionsDir, secretsDir,
    connectStore(target, defaultPool) {
      assert.equal(typeof defaultPool, 'function')
      targets.push(target)
      return pool
    },
  })
  assert.deepEqual(logged, ['Connection service-store: no migrations declared.'])
  // One pool opens the store under the startup bound, the next serves the functions.
  const storeTarget = {
    host: 'service-store', port: 15432, database: 'store_db', user: 'store_user', password: storePassword,
    serverName: upstreamDnsHost,
  }
  assert.deepEqual(targets, [storeTarget, storeTarget])
  // The layout, then a first sweep of expired entries, before the host serves.
  const opened = storeStatements(pool)
  assert.equal(opened[0], 'BEGIN')
  assert.ok(opened.includes('COMMIT'))
  assert.ok(isSweep(pool.queries.at(-1).text))
  assert.equal(typeof pool.listeners.get('error'), 'function')

  for (const name of ['register-business', 'check-business']) {
    const response = await post(host.functionsOrigin, { path: '/api/functions/' + name })
    await response.arrayBuffer()
    assert.equal(response.status, 200)
  }
  const [listing, other] = globalThis.referenceHosts
  assert.deepEqual(Object.getOwnPropertyNames(listing.store).sort(), ['delete', 'get', 'list', 'put'])
  assert.ok(Object.isFrozen(listing.store))
  assert.equal(JSON.stringify(listing).includes(storePassword), false)
  assert.deepEqual(listing.connections, {})
  assert.equal('store' in other, false)
  assert.equal(other.connections['service-store'].database, 'connection_db')
  assert.equal(other.connections['service-store'].user, 'connection_user')

  // The binding's collection runs over the host store as it is handed to a function.
  const leases = storeCollection(listing.store, 'leases')
  assert.deepEqual(await leases.get('a'), { value: { holder: 'a' }, version: '7' })
  assert.deepEqual(pool.queries.at(-1).values, ['leases', 'a'])
})

test('a store driver error reaches the function value-free and is logged value-free', async t => {
  const root = await fixture(t, { manifest: storeManifest() })
  const { connectionsDir, secretsDir } = await mountedStore(t)
  const pool = new StorePool(text => {
    if (text.startsWith('SELECT value::text')) throw new Error(`password ${storePassword} refused at service-store:15432`)
    return { rows: [], rowCount: 0 }
  })
  const { host } = await start(t, root, { connectionsDir, secretsDir, connectStore: () => pool })
  const response = await post(host.functionsOrigin)
  await response.arrayBuffer()
  const [given] = globalThis.referenceHosts
  const lines = []
  t.mock.method(console, 'error', line => lines.push(line))
  await assert.rejects(storeCollection(given.store, 'leases').get('a'), error => {
    assert.equal(error.code, 'store.unavailable')
    assert.equal(error.cause.message, 'The service store did not answer.')
    assert.equal(error.cause.cause, undefined)
    return true
  })
  // An idle connection the pool loses is reported, not thrown.
  pool.listeners.get('error')(new Error(`terminated ${storePassword}`))
  assert.deepEqual(lines, ['The service store did not answer a function.', 'The service store lost an idle connection.'])
})

test('a store that cannot open stops the host before it serves, with a named value-free message, and ends its pool', async t => {
  const module = functionModule('async () => new Response(null)', 'globalThis.storeFunctionLoaded = true')
  const root = await fixture(t, { module, manifest: storeManifest() })
  const { connectionsDir, secretsDir } = await mountedStore(t)
  const failing = (match, error) => text => {
    if (match(text)) throw error
    return { rows: [], rowCount: 0 }
  }
  const canary = `canary ${storePassword}`
  for (const [label, respond, message] of [
    ['unreachable', failing(text => text === 'BEGIN', Object.assign(new Error(canary), { code: 'ECONNREFUSED' })), storeUnreachableMessage],
    ['untrusted', failing(text => text === 'BEGIN', Object.assign(new Error(canary), { code: 'SELF_SIGNED_CERT_IN_CHAIN' })), storeUntrustedWithoutCaMessage],
    ['layout', failing(text => text.startsWith('CREATE TABLE'), Object.assign(new Error(canary), { code: '42501' })),
      'The service store could not create its layout.'],
    ['first sweep', failing(isSweep, Object.assign(new Error(canary), { code: '42501' })),
      'The service store could not remove expired entries.'],
  ]) {
    delete globalThis.storeFunctionLoaded
    const pool = new StorePool(respond)
    await assert.rejects(start(t, root, { connectionsDir, secretsDir, connectStore: () => pool }), error => {
      assert.equal(error.message, message, label)
      assert.equal(error.message.includes('canary'), false, label)
      return true
    })
    assert.equal(pool.ended, 1, label)
    assert.equal(globalThis.storeFunctionLoaded, undefined, label)
  }

  // A start that fails after the store opened ends the pool too.
  const broken = await fixture(t, { module: functionModule('async () => new Response(null)', "throw new Error('module canary')"), manifest: storeManifest() })
  const pool = new StorePool()
  await assert.rejects(start(t, broken, { connectionsDir, secretsDir, connectStore: () => pool }), /Cannot initialize function/)
  // The opening pool and the serving pool are both ended.
  assert.equal(pool.ended, 2)
})

test('the host removes expired store entries in batches at start and every ten minutes, and stops on close', async t => {
  t.mock.timers.enable({ apis: ['setInterval'] })
  const root = await fixture(t, { manifest: storeManifest() })
  const { connectionsDir, secretsDir } = await mountedStore(t)
  let fullBatches = 2
  const pool = new StorePool(text => {
    if (isSweep(text)) return { rows: [], rowCount: fullBatches-- > 0 ? 1000 : 3 }
    return { rows: [], rowCount: 0 }
  })
  const sweeps = () => pool.queries.filter(({ text }) => isSweep(text)).length
  const { host } = await start(t, root, { connectionsDir, secretsDir, connectStore: () => pool })
  // Two full batches, then the one that finds fewer.
  assert.equal(sweeps(), 3)
  t.mock.timers.tick(599_999)
  await settle()
  assert.equal(sweeps(), 3)
  t.mock.timers.tick(1)
  await settle()
  assert.equal(sweeps(), 4)

  const lines = []
  t.mock.method(console, 'error', line => lines.push(line))
  pool.respond = text => {
    if (isSweep(text)) throw new Error(`canary ${storePassword}`)
    return { rows: [], rowCount: 0 }
  }
  t.mock.timers.tick(600_000)
  await settle()
  assert.deepEqual(lines, ['The service store could not remove expired entries.'])
  const response = await post(host.functionsOrigin)
  await response.arrayBuffer()
  assert.equal(response.status, 200)

  await host.close()
  // The opening pool ended at start, the serving pool on close.
  assert.equal(pool.ended, 2)
  const queries = pool.queries.length
  t.mock.timers.tick(600_000)
  await settle()
  assert.equal(pool.queries.length, queries)
})

test('the store reaches its database through the relay with verified TLS and names a refused certificate or relay', async t => {
  const { caPem, pairs } = generateTestPki(t, { dns: `DNS:${upstreamDnsHost}` })
  const caText = await readFile(caPem, 'utf8')
  const dnsCert = { key: await readFile(pairs.dns.key), cert: await readFile(pairs.dns.crt) }
  const root = await fixture(t, { manifest: storeManifest() })
  const through = port => (target, defaultPool) => defaultPool({ ...target, host: loopbackHost, port })

  const { port, observed } = await startSyntheticPgTlsServer(t, dnsCert)
  const verified = await mountedStore(t, { caBundle: caText })
  const { host } = await start(t, root, { ...verified, connectStore: through(port) })
  assert.deepEqual(observed.snis, [upstreamDnsHost])
  assert.ok(observed.sql.some(sql => sql.startsWith('CREATE TABLE IF NOT EXISTS public.registry_store (')))
  assert.ok(observed.sql.some(isSweep))
  await host.close()

  const refusing = await startSyntheticPgTlsServer(t, { ...dnsCert, expectPeerRefusal: true })
  const withoutCa = await mountedStore(t)
  await assert.rejects(start(t, root, { ...withoutCa, connectStore: through(refusing.port) }),
    { message: storeUntrustedWithoutCaMessage })

  await assert.rejects(start(t, root, { ...withoutCa, connectStore: through(await reserveClosedPort()) }),
    { message: storeUnreachableMessage })
})

// Startup reaches the store under the host's 30 s connect bound whatever a function's deadline:
// a long deadline does not hold startup longer, a short one does not fail it.
test('without an injected connection a store that never answers stops startup at the 30 s bound, not a longer function deadline', { timeout: 60_000 }, async t => {
  const manifest = storeManifest()
  manifest.functions[0].timeoutSeconds = 300
  const root = await fixture(t, { manifest })
  const mounted = await mountedStore(t)
  // A relay that accepts TCP and never answers, at the mapped store host.
  const silent = createServer(socket => t.after(() => socket.destroy()))
  await new Promise(resolve => silent.listen(0, loopbackHost, resolve))
  t.after(() => silent.close())
  const mapping = join(mounted.connectionsDir, 'service-store')
  await writeFile(mapping, JSON.stringify({ ...JSON.parse(await readFile(mapping, 'utf8')), port: silent.address().port }))
  const lookup = dns.lookup
  t.mock.method(dns, 'lookup', (host, options, callback) => {
    if (host !== 'service-store') return lookup(host, options, callback)
    const done = typeof options === 'function' ? options : callback
    process.nextTick(() => options?.all
      ? done(null, [{ address: loopbackHost, family: 4 }])
      : done(null, loopbackHost, 4))
  })
  const warnings = []
  const onWarning = warning => warnings.push(warning.name)
  process.on('warning', onWarning)
  t.after(() => process.off('warning', onWarning))

  const started = performance.now()
  await assert.rejects(start(t, root, mounted), { message: storeUnreachableMessage })
  const waited = performance.now() - started
  assert.ok(waited >= 29_000, `the store gave up after ${Math.round(waited)} ms, before its 30 s bound`)
  assert.ok(waited < 40_000, `the store gave up after ${Math.round(waited)} ms, past its 30 s bound`)
  await delay(0)
  assert.deepEqual(warnings.filter(name => name === 'TimeoutNaNWarning'), [])
})

test('the store opens under the 30 s startup bound and serves under the function deadline, with its connect wait capped at 30 s', async t => {
  const { caPem, pairs } = generateTestPki(t, { dns: `DNS:${upstreamDnsHost}` })
  const dnsCert = { key: await readFile(pairs.dns.key), cert: await readFile(pairs.dns.crt) }
  const mounted = await mountedStore(t, { caBundle: await readFile(caPem, 'utf8') })
  // The layout answers after 1.5 s: past a 1 s function deadline, within the startup bound.
  const { port, observed } = await startSyntheticPgTlsServer(t, {
    ...dnsCert,
    onQuery(sql, tlsSocket) {
      if (!sql.startsWith('CREATE TABLE IF NOT EXISTS public.registry_store (')) return false
      setTimeout(() => tlsSocket.write(Buffer.concat([pgCommandComplete('CREATE TABLE'), pgFrame(0x5a, Buffer.from('I'))])), 1500)
      return true
    },
  })
  const boundsFor = async timeoutSeconds => {
    const manifest = storeManifest()
    manifest.functions[0].timeoutSeconds = timeoutSeconds
    const root = await fixture(t, { manifest })
    const options = []
    const { host } = await start(t, root, {
      ...mounted,
      connectStore(target, defaultPool) {
        const pool = defaultPool({ ...target, host: loopbackHost, port })
        options.push(pool.options)
        return pool
      },
    })
    await host.close()
    return options.map(({ connectionTimeoutMillis, query_timeout, statement_timeout }) =>
      ({ connectionTimeoutMillis, query_timeout, statement_timeout }))
  }
  const startup = { connectionTimeoutMillis: 30_000, query_timeout: 30_000, statement_timeout: 30_000 }
  assert.deepEqual(await boundsFor(1), [startup, { connectionTimeoutMillis: 1000, query_timeout: 1000, statement_timeout: 1000 }])
  assert.ok(observed.sql.some(isSweep))
  assert.deepEqual(await boundsFor(300), [startup, { connectionTimeoutMillis: 30_000, query_timeout: 300_000, statement_timeout: 300_000 }])
})
