// The reference host on the call pass. Session's gateway checks a page call, gives it a pass
// and the call's platform headers, and sends it to the host with its public path. The host
// hands each function's module the live request and its remaining budget, with the host
// values the module needs, and passes the module's answer on. The binding validates the
// platform headers and uses the pass when it calls a product.
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import problemMarkers from '../../../../crates/registry-session/tests/fixtures/function-problem-markers.json' with { type: 'json' }
import { bundleDigest, startHost } from '../host.mjs'
import { sessionFunctionOutcome } from '../../../../clients/typescript/preview/tests/route-parity-fixtures.mjs'

const publicOrigin = 'https://apply.example.test'
// The gateway's internal door for functions, as an address: <host>:<port> or unix:<path>.
const productsUrl = '127.0.0.1:8130'
const declarationDigest = 'd'.repeat(64)
const callId = '0af7651916cd43dd8448eb211c80319c'
const caller = { kind: 'person', via: 'page', person: {
  subject: 'synthetic-registrar', issuer: 'https://identity.example.test', signInKind: 'registrar', claims: {},
} }
// What Session's check sets on a page call, the pass included.
const platform = {
  'registry-call-pass': 'rsp1_abcdefgh_' + 'A'.repeat(43),
  'registry-call-id': callId,
  'registry-call-timeout': '9500',
  'registry-call-caller': Buffer.from(JSON.stringify(caller)).toString('base64url'),
  traceparent: `00-${callId}-b7ad6b7169203331-01`,
}
const coordinatorHeader = Buffer.from(JSON.stringify({
  kind: 'service', via: 'coordinator', role: null, clientId: 'test-coordinator',
})).toString('base64url')
const limit = 4 * 1024 * 1024

// A stand-in for the FunctionModule that defineFunction(name, handler) builds. It records what
// the host hands it, and answers as the x-test-answer header asks.
const functionModule = name => `
  import { gzipSync } from 'node:zlib'
  const route = '/api/functions/${name}'
  const gzip = bytes => new Response(gzipSync(bytes), { headers: { 'content-encoding': 'gzip', 'content-type': 'application/octet-stream' } })
  const answers = {
    echo: () => Response.json({ served: true }, { status: 201 }),
    ...Object.fromEntries(Object.entries(${JSON.stringify(sessionFunctionOutcome.answers)}).map(([name, { status, value }]) =>
      [name, () => new Response('Function refused', {
        status, headers: value === null ? {} : { '${sessionFunctionOutcome.header}': value },
      })])),
    own: () => new Response('kept', { headers: [
      ['set-cookie', 'function-pref=compact; Path=' + route + '; HttpOnly; Secure; SameSite=Strict'],
      ['cache-control', 'private, max-age=60'],
      ['content-type', 'text/plain'],
      ['x-function-note', 'kept'],
    ] }),
    public: () => new Response('kept', { headers: [
      ['set-cookie', 'forged=test'],
      ['cache-control', 'public, max-age=60'],
      ['registry-call-id', '${callId}'],
      ['registry-function-outcome', 'unknown'],
      ['x-envoy-upstream-service-time', '27'],
      ['traceparent', 'visitor-trace'],
      ['x-function-note', 'kept'],
    ] }),
    redirect: () => new Response(null, { status: 303, headers: { location: route + '/done' } }),
    exact: () => new Response(new Uint8Array(${limit})),
    past: () => new Response(new Uint8Array(${limit} + 1)),
    'gzip-exact': () => gzip(new Uint8Array(${limit})),
    'gzip-past': () => gzip(new Uint8Array(${limit} + 1)),
    hold: () => new Promise(resolve => { globalThis.referenceRelease = () => resolve(Response.json({ held: true }, { status: 201 })) }),
    throw: () => { throw new Error('synthetic failure with rsp1_abcdefgh_leaked') },
    'not-a-response': () => ({ status: 200 }),
    log: host => {
      host.log({ callId: '${callId}', function: '${name}', note: 'checked' })
      host.log({ callId: '${callId}', function: '${name}', note: 'rsp1_abcdefgh_leaked' })
      return new Response(null, { status: 204 })
    },
  }
  export default {
    name: '${name}',
    async handle(request, host) {
      globalThis.referenceHandled?.push({
        function: '${name}', method: request.method, url: request.url, headers: [...request.headers],
        body: await request.text(), keys: Object.keys(host).sort(), host: { ...host, log: typeof host.log },
      })
      return answers[request.headers.get('x-test-answer') ?? 'echo'](host)
    },
    notStarted(request) {
      globalThis.referenceNotStarted?.push({ function: '${name}', url: request.url, headers: [...request.headers] })
      return Response.json({ code: 'function.not-started', traceId: request.headers.get('registry-call-id') },
        { status: 503, headers: { 'retry-after': '1', 'content-type': 'application/problem+json' } })
    },
    async releaseNotStarted(request, _host, status) {
      globalThis.referenceReleased?.(request.headers.get('registry-call-id'), status)
    },
  }
`

// The manifest rstack dev export-preview writes: function items with their entry, secrets and
// limits, and the declaration digest and service id.
const manifestFor = functions => ({
  declarationDigest,
  serviceId: 'business-registration',
  product: { id: 'businesses', profile: 'business-registrar' },
  preview: { page: '/' },
  functions: functions.map(item => ({
    entry: `functions/${item.id}.mjs`, secrets: [], timeoutSeconds: 10, bodyBytes: 65_536,
    concurrency: { perCaller: 4, total: 8 }, ...item,
  })),
  staticOutput: 'project/web/dist',
})

async function fixture(t, { functions = [{ id: 'register-business' }], module = functionModule } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'reference-host-pass-'))
  t.after(() => rm(root, { recursive: true }))
  await mkdir(join(root, 'functions'))
  await mkdir(join(root, 'project/web/dist'), { recursive: true })
  await writeFile(join(root, 'project/web/dist/index.html'), 'index.html')
  await writeFile(join(root, 'manifest.json'), JSON.stringify(manifestFor(functions)))
  for (const { id } of functions) await writeFile(join(root, 'functions', id + '.mjs'), module(id))
  return root
}

async function start(t, root, options = {}) {
  globalThis.referenceHandled = []
  globalThis.referenceNotStarted = []
  const host = await startHost(root, await bundleDigest(root), {
    functionsPort: 0, pagesPort: 0, publicOrigin, productsUrl, report: () => {}, ...options,
  })
  t.after(host.close)
  return host
}

const call = (host, path, { method = 'POST', headers = {}, body } = {}) =>
  fetch(host.functionsOrigin + path, { method, headers: { ...platform, ...headers }, body, redirect: 'manual' })

test('a function gets the request as the gateway sent it, with any method, its public path and query', async t => {
  const root = await fixture(t)
  const host = await start(t, root)
  const path = '/api/functions/register-business/records/7?view=full&page=2'
  const sent = { 'idempotency-key': 'synthetic-key-1', 'x-page-header': 'kept', accept: 'application/json' }
  for (const method of ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']) {
    const body = ['GET', 'HEAD'].includes(method) ? undefined : 'payload for ' + method
    globalThis.referenceHandled = []
    const response = await call(host, path, { method, headers: sent, body })
    assert.equal(response.status, 201, method)
    const [handled] = globalThis.referenceHandled
    assert.equal(handled.method, method)
    assert.equal(handled.url, publicOrigin + path)
    assert.equal(handled.body, body ?? '')
    const seen = new Map(handled.headers)
    for (const [name, value] of Object.entries({ ...platform, ...sent })) {
      if (name === 'registry-call-timeout') {
        const left = Number(seen.get(name))
        assert.ok(Number.isInteger(left) && left > Number(value) - 1000 && left <= Number(value), `${method} ${name}`)
      } else {
        assert.equal(seen.get(name), value, `${method} ${name}`)
      }
    }
  }
})

test('the host holds no token: it serves a call that carries none and adds none', async t => {
  const root = await fixture(t)
  const host = await start(t, root)
  assert.equal((await call(host, '/api/functions/register-business', { body: '{}' })).status, 201)
  const [handled] = globalThis.referenceHandled
  assert.equal(new Map(handled.headers).get('authorization'), undefined)
  // The module has only the values the host authorises for the call.
  assert.deepEqual(handled.keys, ['bundleDigest', 'connections', 'declarationDigest', 'limits', 'log', 'productsUrl', 'secrets', 'serviceId'])
  assert.deepEqual(handled.host, {
    productsUrl, secrets: {}, connections: {}, bundleDigest: await bundleDigest(root), declarationDigest,
    serviceId: 'business-registration', limits: { timeoutSeconds: 10, bodyBytes: 65_536 }, log: 'function',
  })
  assert.doesNotMatch(JSON.stringify(handled.host), /bearer|rsp1_/iu)
})

test("a function's answer reaches the caller as the function gave it, its own cookie and redirect included", async t => {
  const host = await start(t, await fixture(t))
  const own = await call(host, '/api/functions/register-business', { headers: { 'x-test-answer': 'own' } })
  assert.equal(own.status, 200)
  assert.deepEqual(own.headers.getSetCookie(),
    ['function-pref=compact; Path=/api/functions/register-business; HttpOnly; Secure; SameSite=Strict'])
  assert.equal(own.headers.get('cache-control'), 'private, max-age=60')
  assert.equal(own.headers.get('x-function-note'), 'kept')
  assert.equal(await own.text(), 'kept')
  const redirect = await call(host, '/api/functions/register-business', { headers: { 'x-test-answer': 'redirect' } })
  assert.equal(redirect.status, 303)
  assert.equal(redirect.headers.get('location'), '/api/functions/register-business/done')
})

test('public responses are no-store and the host emits no request logs', async t => {
  const host = await start(t, await fixture(t), { report: undefined })
  const stdout = t.mock.method(console, 'log', () => {})
  const stderr = t.mock.method(console, 'error', () => {})
  const route = '/api/functions/register-business'
  const headers = {
    'registry-call-caller': Buffer.from(JSON.stringify({ kind: 'public', via: 'public' })).toString('base64url'),
    cookie: 'visitor=synthetic-cookie',
    'x-forwarded-for': '192.0.2.55',
  }
  const answer = await call(host, route, { headers: { ...headers, 'x-test-answer': 'public' } })
  assert.equal(answer.status, 200)
  assert.equal(answer.headers.get('cache-control'), 'no-store')
  assert.equal(answer.headers.get('x-function-note'), 'kept')
  for (const header of ['set-cookie', 'registry-call-id', 'registry-function-outcome',
    'traceparent', 'x-envoy-upstream-service-time']) {
    assert.equal(answer.headers.get(header), null, header)
  }
  assert.equal(await answer.text(), 'kept')
  assert.equal(await globalThis.referenceHandled[0].host.publicResponseStatus, 200)
  const failed = await call(host, route, { headers: { ...headers, 'x-test-answer': 'throw' } })
  assert.equal(failed.headers.get('cache-control'), 'no-store')
  assert.equal((await failed.json()).traceId, undefined)
  const tooLarge = await call(host, route, { headers: { ...headers, 'x-test-answer': 'past' } })
  assert.equal(tooLarge.status, 500)
  assert.equal(await globalThis.referenceHandled[2].host.publicResponseStatus, 500)
  const log = await call(host, route, { headers: { ...headers, 'x-test-answer': 'log' } })
  assert.equal(log.status, 204)
  const received = new Map(globalThis.referenceHandled[0].headers)
  assert.equal(received.has('cookie'), false)
  assert.equal(received.has('x-forwarded-for'), false)
  assert.equal(stdout.mock.calls.length, 0)
  assert.equal(stderr.mock.calls.length, 0)
})

test('the reference host relays the function outcome header only on answers', async t => {
  const { header, answers } = sessionFunctionOutcome
  const host = await start(t, await fixture(t))
  for (const [testAnswer, { status, value }] of Object.entries(answers)) {
    const answer = await call(host, '/api/functions/register-business', {
      headers: { 'x-test-answer': testAnswer, [header.toUpperCase()]: value ?? 'not-written' },
    })
    assert.deepEqual([answer.status, answer.headers.get(header), await answer.text()], [status, value, 'Function refused'])
  }
  assert.deepEqual(globalThis.referenceHandled.map(call => new Map(call.headers).get(header)), [undefined, undefined, undefined])
})

test('an answer past 4 MiB is 500 function.answer-too-large, with the call id', async t => {
  const host = await start(t, await fixture(t))
  const exact = await call(host, '/api/functions/register-business', { headers: { 'x-test-answer': 'exact' } })
  assert.equal(exact.status, 200)
  assert.equal((await exact.arrayBuffer()).byteLength, limit)
  const past = await call(host, '/api/functions/register-business', { headers: { 'x-test-answer': 'past' } })
  assert.equal(past.status, 500)
  assert.equal(past.headers.get('content-type'), 'application/problem+json')
  assert.equal(past.headers.get('registry-call-id'), callId)
  const problem = await past.json()
  assert.deepEqual([problem.status, problem.code, problem.traceId], [500, 'function.answer-too-large', callId])
  assert.equal(problem.type, 'https://id.registrystack.org/problems/registry-platform/function/answer-too-large')
})

test('an answer is decoded from its content coding, and the 4 MiB limit counts the decoded bytes', async t => {
  const host = await start(t, await fixture(t))
  const exact = await call(host, '/api/functions/register-business', { headers: { 'x-test-answer': 'gzip-exact' } })
  assert.equal(exact.status, 200)
  assert.equal(exact.headers.get('content-encoding'), null)
  assert.equal(exact.headers.get('content-type'), 'application/octet-stream')
  assert.equal((await exact.arrayBuffer()).byteLength, limit)
  const past = await call(host, '/api/functions/register-business', { headers: { 'x-test-answer': 'gzip-past' } })
  assert.equal(past.status, 500)
  assert.equal((await past.json()).code, 'function.answer-too-large')
})

test('a module that throws or answers with no Response is 500 function.failed, with the call id and no error text', async t => {
  const host = await start(t, await fixture(t))
  const errors = t.mock.method(console, 'error', () => {})
  for (const answer of ['throw', 'not-a-response']) {
    const failed = await call(host, '/api/functions/register-business', { headers: { 'x-test-answer': answer } })
    assert.equal(failed.status, 500, answer)
    assert.equal(failed.headers.get('content-type'), 'application/problem+json')
    assert.equal(failed.headers.get('registry-call-id'), callId)
    const text = await failed.text()
    assert.doesNotMatch(text, /synthetic failure|rsp1_/u)
    const problem = JSON.parse(text)
    assert.deepEqual([problem.status, problem.code, problem.traceId], [500, 'function.failed', callId])
    assert.equal(problem.type, 'https://id.registrystack.org/problems/registry-platform/function/failed')
    assert.deepEqual({
      outcomeUnknown: problem.outcomeUnknown, marker: failed.headers.get(problemMarkers.header),
    }, problemMarkers.cases.hostFailure)
  }
  assert.ok(errors.mock.calls.every(entry => !entry.arguments.join(' ').includes('rsp1_')))
})

test('a deadline reached before dispatch leaves the outcome marker absent', async t => {
  const host = await start(t, await fixture(t))
  const answer = await call(host, '/api/functions/register-business', { headers: { 'registry-call-timeout': '0' } })
  const problem = await answer.json()
  assert.deepEqual([answer.status, problem.code], [504, 'function.timeout'])
  assert.deepEqual({
    outcomeUnknown: problem.outcomeUnknown, marker: answer.headers.get(problemMarkers.header),
  }, problemMarkers.cases.deadlineBeforeDispatch)
  assert.deepEqual(globalThis.referenceHandled, [])
})

test('a draining host answers a new call with the module\'s notStarted, and closes once calls in flight end', async t => {
  const host = await start(t, await fixture(t))
  const held = call(host, '/api/functions/register-business', { headers: { 'x-test-answer': 'hold' } })
  while (!globalThis.referenceRelease) await new Promise(resolve => setTimeout(resolve, 5))
  let closed = false
  const closing = host.close().then(() => { closed = true })
  const refused = await call(host, '/api/functions/register-business/records', { method: 'GET' })
  assert.equal(refused.status, 503)
  assert.equal(refused.headers.get('retry-after'), '1')
  assert.deepEqual(await refused.json(), { code: 'function.not-started', traceId: callId })
  const [notStarted] = globalThis.referenceNotStarted
  assert.equal(notStarted.function, 'register-business')
  assert.equal(notStarted.url, publicOrigin + '/api/functions/register-business/records')
  assert.equal(new Map(notStarted.headers).get('registry-call-id'), callId)
  assert.equal(globalThis.referenceHandled.length, 1)
  assert.equal(closed, false)
  globalThis.referenceRelease()
  assert.equal((await held).status, 201)
  await closing
  assert.equal(closed, true)
})

test('the host serves only the public path of a function and what lies below it', async t => {
  const host = await start(t, await fixture(t))
  for (const path of [
    '/functions/register-business', '/api/functions/register-businesses', '/api/functions/unknown', '/api/functions/',
  ]) {
    assert.equal((await call(host, path, { body: '{}' })).status, 404, path)
  }
  assert.deepEqual(globalThis.referenceHandled, [])
})

test('the host releases the pass for a known function whose HTTP method it refuses', async t => {
  const host = await start(t, await fixture(t))
  const released = []
  globalThis.referenceReleased = (id, status) => released.push([id, status])
  t.after(() => { delete globalThis.referenceReleased })
  const status = await new Promise((resolve, reject) => {
    const request = httpRequest(host.functionsOrigin + '/api/functions/register-business', {
      method: 'TRACE', headers: platform,
    }, response => {
      response.resume()
      response.once('end', () => resolve(response.statusCode))
      response.once('error', reject)
    })
    request.once('error', reject)
    request.end()
  })
  assert.equal(status, 405)
  assert.deepEqual(released, [[callId, status]])
  assert.deepEqual(globalThis.referenceHandled, [])
})

test('the host needs the public origin before it starts', async t => {
  const root = await fixture(t)
  await assert.rejects(startHost(root, await bundleDigest(root), {
    functionsPort: 0, pagesPort: 0, productsUrl, report: () => {},
  }), /public origin/iu)
})

test('the host refuses a function module that is not the FunctionModule defineFunction returns', async t => {
  const modules = {
    'a handler factory': () => 'export default () => async () => new Response(null)\n',
    'no notStarted': name => `export default { name: '${name}', handle: async () => new Response(null) }\n`,
    'no handle': name => `export default { name: '${name}', notStarted: () => new Response(null, { status: 503 }) }\n`,
    'another name': () => `export default { name: 'other-function', handle: async () => new Response(null), notStarted: () => new Response(null, { status: 503 }) }\n`,
  }
  for (const [label, module] of Object.entries(modules)) {
    const root = await fixture(t, { module })
    await assert.rejects(start(t, root), error =>
      /defineFunction/u.test(error.message) && error.message.includes('register-business'), label)
  }
})

test('a function gets the secrets it declared, read from their files, and no other', async t => {
  const secrets = await mkdtemp(join(tmpdir(), 'reference-host-secrets-'))
  t.after(() => rm(secrets, { recursive: true }))
  await writeFile(join(secrets, 'notice-key'), 'synthetic-notice-key', { mode: 0o600 })
  await writeFile(join(secrets, 'other-key'), 'synthetic-other-key', { mode: 0o600 })
  const functions = [{ id: 'register-business', secrets: ['notice-key'] }, { id: 'check-business' }]
  const root = await fixture(t, { functions })
  const host = await start(t, root, { secretsDir: secrets })
  await call(host, '/api/functions/register-business', { body: '{}' })
  await call(host, '/api/functions/check-business', { body: '{}' })
  assert.deepEqual(globalThis.referenceHandled.map(handled => [handled.function, handled.host.secrets]), [
    ['register-business', { 'notice-key': 'synthetic-notice-key' }],
    ['check-business', {}],
  ])
  const missing = await fixture(t, { functions: [{ id: 'register-business', secrets: ['absent-key'] }] })
  await assert.rejects(start(t, missing, { secretsDir: secrets }), error =>
    error.message.includes('register-business') && error.message.includes('absent-key'))
})

test('function logs go to stderr, without passes, and call outcomes stay on stdout', async t => {
  const host = await start(t, await fixture(t), { report: undefined })
  const logged = t.mock.method(console, 'log', () => {})
  const errors = t.mock.method(console, 'error', () => {})
  assert.equal((await call(host, '/api/functions/register-business', { headers: { 'x-test-answer': 'log' } })).status, 204)
  const stdout = logged.mock.calls.map(entry => entry.arguments[0])
  const stderr = errors.mock.calls.map(entry => entry.arguments[0])
  assert.ok([...stdout, ...stderr].every(line => !line.includes('rsp1_')))
  assert.deepEqual(stdout.map(JSON.parse), [{ function: 'register-business', caller: 'page', status: 204 }])
  assert.deepEqual(stderr.map(JSON.parse), [
    { callId, function: 'register-business', note: 'checked' },
    { function: 'register-business', message: 'A function log line held a call pass and was dropped.' },
  ])
})

test('function error diagnostics scrub mounted secrets and credential patterns', async t => {
  const secrets = await mkdtemp(join(tmpdir(), 'reference-host-diagnostics-'))
  t.after(() => rm(secrets, { recursive: true }))
  const canaries = {
    secret: 'fixture secret with "quotes"\nand a second line',
    bearer: 'fixture.opaque-bearer.value',
    basic: 'Zml4dHVyZS1vbmx5OmNyZWRlbnRpYWw=',
    jwt: ['eyJhbGciOiJub25lIn0', 'eyJzdWIiOiJmaXh0dXJlIn0', 'fixture-signature'].join("."),
    password: 'fixture-connection-password',
  }
  await writeFile(join(secrets, 'api-key'), canaries.secret + '\n', { mode: 0o600 })
  const root = await fixture(t, {
    functions: [{ id: 'register-business', secrets: ['api-key'] }],
    module: name => `
      export default {
        name: ${JSON.stringify(name)},
        async handle(_request, host) {
          const { bearer, basic, jwt, password } = ${JSON.stringify(canaries)}
          const message = 'Client failed with ' + host.secrets['api-key']
            + ', bEaReR ' + bearer + ', Basic ' + basic + ', ' + jwt
            + ', postgres://fixture-user:' + password + '@database.example.test/app'
          const stack = 'Error: ' + message + '\\n    at sendNotice (fixture.mjs:12:3)'
          host.log({ level: 'error', message, diagnostic: { stack } })
          return new Response(JSON.stringify({ code: 'function.failed', detail: message, stack }), {
            status: 500, headers: { 'content-type': 'application/problem+json' },
          })
        },
        notStarted: () => new Response(null, { status: 503 }),
      }
    `,
  })
  const host = await start(t, root, { secretsDir: secrets })
  const logged = t.mock.method(console, 'error', () => {})
  const response = await call(host, '/api/functions/register-business')
  assert.equal(response.status, 500)
  const problem = await response.json()
  assert.equal(problem.code, 'function.failed')
  const [logLine] = logged.mock.calls.map(entry => JSON.parse(entry.arguments[0]))
  assert.equal(logged.mock.calls.length, 1)
  assert.equal(logLine.function, 'register-business')
  for (const text of [logLine.message, logLine.diagnostic.stack, problem.detail, problem.stack]) {
    assert.ok(text.startsWith('Client failed with ') || text.startsWith('Error: Client failed with '))
    for (const [kind, value] of Object.entries(canaries)) {
      assert.equal(text.includes(value), false, kind + ' must be scrubbed')
    }
  }
  assert.ok(problem.stack.includes('at sendNotice (fixture.mjs:12:3)'))
})

test('a Coordinator call preserves the platform headers from Session without a pass or bearer', async t => {
  const host = await start(t, await fixture(t))
  const headers = { ...platform, 'registry-call-caller': coordinatorHeader }
  delete headers['registry-call-pass']
  const response = await fetch(host.functionsOrigin + '/api/functions/register-business', {
    method: 'POST', body: '{}', headers,
  })
  assert.equal(response.status, 201)
  const seen = new Map(globalThis.referenceHandled[0].headers)
  assert.equal(seen.get('registry-call-pass'), undefined)
  assert.equal(seen.get('authorization'), undefined)
  for (const [name, value] of Object.entries(headers)) {
    // The host forwards the budget left after the time it already spent, so it may be lower.
    if (name === 'registry-call-timeout') {
      const left = Number(seen.get(name))
      assert.ok(Number.isInteger(left) && left > Number(value) - 1000 && left <= Number(value), name)
    } else {
      assert.equal(seen.get(name), value, name)
    }
  }
})
