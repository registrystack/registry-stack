import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import { promisify } from 'node:util'
import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { chmod, copyFile, mkdtemp, mkdir, readFile, realpath, writeFile, rm, symlink } from 'node:fs/promises'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { createServer, request as httpRequest } from 'node:http'
import { once } from 'node:events'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { bundleDigest, startHost } from '../host.mjs'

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
    env: { ...env, ...values }, encoding: 'utf8', timeout: 3_000,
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

async function mountedConnections(t, user = 'fixture+user') {
  const directory = await mkdtemp(join(tmpdir(), 'reference-connections-'))
  t.after(() => rm(directory, { recursive: true }))
  const connectionsDir = join(directory, 'connections')
  const secretsDir = join(directory, 'secrets')
  await mkdir(connectionsDir)
  await mkdir(secretsDir)
  for (const [name, address] of Object.entries({
    ledger: { kind: 'postgres', host: 'connection-ledger', port: 15432, database: 'public records/#' },
    terminal: { kind: 'tcp', host: 'connection-terminal', port: 15432 },
    unused: { kind: 'tcp', host: 'connection-unused', port: 15432 },
  })) {
    await writeFile(join(connectionsDir, name + '.json'), JSON.stringify(address))
  }
  const credentials = { user, password: 'canary p@ss:%/#?' }
  await writeFile(join(secretsDir, 'projected'), JSON.stringify(credentials), { mode: 0o600 })
  await symlink('projected', join(secretsDir, 'connection-ledger'))
  return { connectionsDir, secretsDir, credentials }
}

test('the host exposes only declared function connections and encodes PostgreSQL URL components', async t => {
  const { connectionsDir, secretsDir } = await mountedConnections(t)
  const root = await fixture(t, { manifest: connectionManifest() })
  const manifestSha256 = createHash('sha256').update(await readFile(join(root, 'manifest.json'))).digest('hex')
  const { host } = await start(t, root, { connectionsDir, secretsDir, manifestSha256 })
  for (const name of ['register-business', 'check-business']) {
    const response = await post(host.functionsOrigin, { path: '/api/functions/' + name })
    assert.equal(response.status, 200)
    await response.arrayBuffer()
  }
  const [first, second] = globalThis.referenceHosts
  const { ledger } = first.connections
  assert.deepEqual(first.connections, { ledger: {
    kind: 'postgres',
    url: 'postgresql://fixture%2Buser:canary%20p%40ss%3A%25%2F%23%3F@connection-ledger:15432/public%20records%2F%23',
  } })
  assert.deepEqual(second.connections, { terminal: { kind: 'tcp', host: 'connection-terminal', port: 15432 } })
  assert.ok(Object.isFrozen(first.connections) && Object.isFrozen(ledger) && Object.isFrozen(second.connections.terminal))
  assert.deepEqual(first.secrets, {})
  assert.deepEqual(second.secrets, {})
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
      const { url } = call.connections.ledger
      const encodedPassword = new URL(url).password
      const detail = ['${message}', url, encodeURIComponent(url), decodeURIComponent(encodedPassword),
        encodedPassword, encodeURIComponent(encodedPassword)].join(' ')
      call.log({ level: 'info', callId: '${callId}', message: '${message}' })
      call.log({ level: 'error', callId: '${callId}', message: detail, fields: { [encodedPassword]: detail } })
      return Response.json({ code: 'function.failed', detail, stack: detail }, {
        status: 500, headers: { 'content-type': 'application/problem+json' },
      })
    }`)
    const root = await fixture(t, { module, manifest: connectionManifest() })
    const { host } = await start(t, root, mounted)
    const response = await post(host.functionsOrigin)
    assert.equal(response.status, 500)
    const problem = await response.json()
    const expected = message + ' [redacted]'.repeat(5)
    assert.deepEqual(lines[0], { level: 'info', callId, message, function: 'register-business' })
    assert.equal(lines.length, 2)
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

test('the host frees the function slots when the client aborts a partial request body', { timeout: 5_000 }, async t => {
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
  assert.ok(faults.mock.calls.every(({ arguments: args }) =>
    args[0] === 'The reference host could not answer a request.'))
})

// A function that answers with as many bytes as the page asks for.
const sizedModule = functionModule('async request => new Response(new Uint8Array((await request.json()).size))')

test('a page gets 500 function.answer-too-large for a function answer past 4 MiB, and the outcome says so', async t => {
  const { host, outcomes } = await start(t, await fixture(t, { module: sizedModule }))
  const limit = 4 * 1024 * 1024
  const whole = await post(host.functionsOrigin, { body: { size: limit } })
  assert.equal(whole.status, 200)
  assert.equal((await whole.arrayBuffer()).byteLength, limit)
  const past = await post(host.functionsOrigin, { body: { size: limit + 1 } })
  await assertProblem(past, 500, 'function.answer-too-large')
  assert.deepEqual(outcomes.map(outcome => outcome.status), [200, 500])
})

// The host decodes the content codings Node's fetch decodes before the 4 MiB limit applies.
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

test('a page gets a function answer decoded from its content coding, and 500 once decoded past 4 MiB', async t => {
  const module = functionModule(`async request => {
      const { size, coding } = await request.json()
      const body = coding === 'corrupt' ? Buffer.from('not a gzip stream') : encoders[coding](Buffer.alloc(size, 'x'))
      return new Response(body, { headers: { 'content-type': 'text/plain', 'content-encoding': coding === 'corrupt' ? 'gzip' : coding } })
    }`, `
    import { brotliCompressSync, gzipSync, zstdCompressSync } from 'node:zlib'
    const encoders = { gzip: gzipSync, br: brotliCompressSync, zstd: zstdCompressSync }
  `)
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  const limit = 4 * 1024 * 1024
  const whole = await post(host.functionsOrigin, { body: { size: limit, coding: 'gzip' } })
  assert.equal(whole.status, 200)
  assert.equal(whole.headers.get('content-encoding'), null)
  assert.ok((await whole.text()) === 'x'.repeat(limit))
  const past = await post(host.functionsOrigin, { body: { size: limit + 1, coding: 'gzip' } })
  await assertProblem(past, 500, 'function.answer-too-large')
  for (const coding of ['br', 'zstd']) {
    assert.equal(await (await post(host.functionsOrigin, { body: { size: 64, coding } })).text(), 'x'.repeat(64), coding)
  }
  // A body that its coding cannot decode is a failed answer.
  await assertProblem(await post(host.functionsOrigin, { body: { coding: 'corrupt' } }), 500, 'function.failed')
  assert.deepEqual(outcomes.map(outcome => outcome.status), [200, 500, 200, 200, 500])
})

// A function's answer stream may take forever to stop. The host answers without waiting for it,
// and reports a stream that fails to stop apart from the answer.
test('a page gets a redirect as the function gave it, and 500 at once for an oversized answer whose stream never stops', { timeout: 10_000 }, async t => {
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
      }))
    }`)
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  globalThis.referenceCancelled = []
  t.after(() => { delete globalThis.referenceCancelled })
  const redirect = await post(host.functionsOrigin, { body: 'redirect' })
  assert.equal(redirect.status, 302)
  assert.equal(redirect.headers.get('location'), '/elsewhere')
  for (const kind of ['oversized', 'failing']) {
    await assertProblem(await post(host.functionsOrigin, { body: kind }), 500, 'function.answer-too-large', kind)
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
    const streaming = post(host.functionsOrigin, { body: kind }).finally(() => { settled = true })
    const answer = await post(host.functionsOrigin, { body: 'other' })
    assert.equal(await answer.text(), 'served', kind)
    assert.equal(settled, false, kind)
    globalThis.referenceStop = true
    assert.equal((await streaming).status, 200, kind)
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
  for (const [name, value] of Object.entries(headers)) assert.equal(page.headers[name], value, name)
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
    encoding: 'utf8', timeout: 3_000,
  })
  assert.equal(result.status, 1, result.error)
  assert.match(result.stderr, /FUNCTION_HOST_KEY_FILE.*machine door/u)
})

test('the reference host reads --version from a sibling VERSION file and ignores REGISTRY_FUNCTIONS_VERSION', async t => {
  const cli = fileURLToPath(new URL('../host.mjs', import.meta.url))
  const fromSource = spawnSync(process.execPath, [cli, '--version'], {
    env: { TMPDIR: tmpdir(), REGISTRY_FUNCTIONS_VERSION: '9.9.9' },
    encoding: 'utf8', timeout: 3_000,
  })
  assert.equal(fromSource.status, 0, fromSource.error || fromSource.stderr)
  assert.equal(fromSource.stdout, 'functions-host development\n')

  const staged = await mkdtemp(join(tmpdir(), 'host-version-'))
  t.after(() => rm(staged, { recursive: true, force: true }))
  await copyFile(cli, join(staged, 'host.mjs'))
  await copyFile(fileURLToPath(new URL('../static-types.json', import.meta.url)), join(staged, 'static-types.json'))
  await copyFile(fileURLToPath(new URL('../egress-fetch.mjs', import.meta.url)), join(staged, 'egress-fetch.mjs'))
  await symlink(fileURLToPath(new URL('../node_modules', import.meta.url)), join(staged, 'node_modules'))
  await writeFile(join(staged, 'VERSION'), '0.56.1\n')
  const fromImage = spawnSync(process.execPath, [join(staged, 'host.mjs'), '--version'], {
    env: { TMPDIR: tmpdir(), REGISTRY_FUNCTIONS_VERSION: '9.9.9' },
    encoding: 'utf8', timeout: 3_000,
  })
  assert.equal(fromImage.status, 0, fromImage.error || fromImage.stderr)
  assert.equal(fromImage.stdout, 'functions-host 0.56.1\n')
})

test('startHost exempts mapped connection relays alongside the products door and sends unlisted loopback through the proxy', async t => {
  const { connectionsDir, secretsDir } = await mountedConnections(t)
  const root = await fixture(t, {
    manifest: connectionManifest(),
    module: functionModule(`async (request) => {
      const target = new URL(request.url).searchParams.get('target')
      const response = await fetch(target)
      return Response.json({ status: response.status, body: await response.text(), noProxy: process.env.NO_PROXY })
    }`),
  })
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

  const preload = fileURLToPath(new URL('../egress-fetch.mjs', import.meta.url))
  const hostUrl = new URL('../host.mjs', import.meta.url).href
  const proxyOrigin = `http://127.0.0.1:${proxy.address().port}`
  const doorAddr = `127.0.0.1:${door.address().port}`
  const unlistedUrl = `http://127.0.0.1:${unlisted.address().port}/probe`

  const childScript = `
    import assert from 'node:assert/strict'
    import { Agent } from 'undici'
    import { startHost } from ${JSON.stringify(hostUrl)}
    const [bundleDir, expectedDigest, connectionsDir, secretsDir, productsUrl, targetUrl, expectedNoProxy] = process.argv.slice(1)
    const host = await startHost(bundleDir, expectedDigest, {
      functionsPort: 0, pagesPort: 0, publicOrigin: ${JSON.stringify(publicOrigin)},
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

  // 1. TCP door + mapped connections: unlisted loopback gets 403 via proxy, door works directly.
  const execFileAsync = promisify(execFile)
  const recipeDir = fileURLToPath(new URL('..', import.meta.url))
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
  assert.equal(tcpResult.stderr, '')
  assert.deepEqual(JSON.parse(tcpResult.stdout), {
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
  assert.equal(doorCall.stderr, '')
  assert.deepEqual(JSON.parse(doorCall.stdout), {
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
  assert.equal(unixResult.stderr, '')
  assert.deepEqual(JSON.parse(unixResult.stdout), {
    status: 403, body: 'proxy-denied', noProxy: unixExpectedNoProxy,
  })
  assert.equal(unlistedHits, 0)
})
