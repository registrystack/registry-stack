import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { mkdtemp, mkdir, realpath, writeFile, rm, symlink } from 'node:fs/promises'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { request as httpRequest } from 'node:http'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { test } from 'node:test'
import { bundleDigest, startHost } from '../host.mjs'

const route = '/functions/register-business'
const hostKey = 'synthetic-function-host-key-0123456789abcdef'
const submission = { legalName: 'Harbour Bicycle Cooperative', registrationNumber: 'BR-2026-001' }

// A stand-in for a compiled defineFunction binding: it records the prepared run it was given,
// each call it enters, and each call it serves. The body "fail" throws an error whose text
// holds request values.
const bindingModule = `
  export default run => {
    globalThis.referencePrepared?.push(run)
    return async (request, caller) => {
      globalThis.referenceEntered?.push(caller)
      const body = await request.text()
      globalThis.referenceCalls?.push({
        caller, path: new URL(request.url).pathname, authorization: request.headers.get('authorization'), body,
      })
      if (body === 'fail') throw new Error('synthetic failure: ' + body + ' ' + request.headers.get('authorization'))
      return Response.json({ received: JSON.parse(body) })
    }
  }
`

const manifestFor = (functions, coordinatorFunctions, page = '/') => ({
  product: { id: 'businesses', profile: 'business-registrar' },
  preview: { page, functions, ...coordinatorFunctions ? { coordinatorFunctions } : {} },
  functions: [...functions, ...coordinatorFunctions ?? []],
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
  for (const name of Array.isArray(named) ? named : []) {
    if (typeof name === 'string' && /^[a-z][a-z0-9_-]*$/u.test(name)) await writeFile(join(root, 'functions', name + '.mjs'), module)
  }
  for (const name of pages) {
    await mkdir(join(root, 'project/web/dist', name, '..'), { recursive: true })
    await writeFile(join(root, 'project/web/dist', name), name)
  }
  return root
}

async function keyFile(t, contents = hostKey + '\n') {
  const root = await mkdtemp(join(tmpdir(), 'reference-host-key-'))
  t.after(() => rm(root, { recursive: true }))
  const path = join(root, 'function-host-key')
  await writeFile(path, contents, { mode: 0o600 })
  return path
}

async function start(t, root, options = {}) {
  const outcomes = []
  globalThis.referencePrepared = []
  globalThis.referenceCalls = []
  globalThis.referenceEntered = []
  const host = await startHost(root, await bundleDigest(root), {
    functionsPort: 0, pagesPort: 0, coordinatorPort: 0, report: outcome => outcomes.push(outcome), ...options,
  })
  t.after(host.close)
  return { host, outcomes }
}

function post(origin, { path = route, body = submission, authorization = 'Bearer synthetic.caller.token' } = {}) {
  const headers = { 'content-type': 'application/json' }
  if (authorization) headers.authorization = authorization
  return fetch(origin + path, { method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body) })
}

test('the host builds each function from its default export and serves it to a page', async t => {
  const { host, outcomes } = await start(t, await fixture(t))
  const response = await post(host.functionsOrigin)
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { received: submission })
  // The prepared run rstack dev gives a function: the product's BReg connection, no credential.
  assert.deepEqual(globalThis.referencePrepared, [{ products: { businesses: { baseUrl: 'http://127.0.0.1:8100' } } }])
  assert.ok(Object.isFrozen(globalThis.referencePrepared[0].products.businesses))
  // The binding receives the gateway's person bearer, and hands it to its product client.
  assert.deepEqual(globalThis.referenceCalls, [{
    caller: 'page', path: route, authorization: 'Bearer synthetic.caller.token', body: JSON.stringify(submission),
  }])
  assert.deepEqual(outcomes, [{ function: 'register-business', caller: 'page', status: 200 }])
})

// A function that answers with as many bytes as the page asks for.
const sizedModule = `
  export default () => async request => new Response(new Uint8Array((await request.json()).size))
`

test('a page gets 502 for a function answer past 4 MiB, and the outcome says so', async t => {
  const { host, outcomes } = await start(t, await fixture(t, { module: sizedModule }))
  const limit = 4 * 1024 * 1024
  const whole = await post(host.functionsOrigin, { body: { size: limit } })
  assert.equal(whole.status, 200)
  assert.equal((await whole.arrayBuffer()).byteLength, limit)
  const past = await post(host.functionsOrigin, { body: { size: limit + 1 } })
  assert.equal(past.status, 502)
  assert.equal(past.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await past.json(), { message: 'Preview service unavailable' })
  assert.deepEqual(outcomes.map(outcome => outcome.status), [200, 502])
})

// The rstack dev gateway reads a function's answer over HTTP, and its client decodes the
// content codings it supports before the 4 MiB limit applies.
test('a page gets a function answer decoded from its content coding, and 502 once decoded past 4 MiB', async t => {
  const module = `
    import { brotliCompressSync, gzipSync, zstdCompressSync } from 'node:zlib'
    const encoders = { gzip: gzipSync, br: brotliCompressSync, zstd: zstdCompressSync }
    export default () => async request => {
      const { size, coding } = await request.json()
      return new Response(encoders[coding](Buffer.alloc(size, 'x')),
        { headers: { 'content-type': 'text/plain', 'content-encoding': coding } })
    }
  `
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  const limit = 4 * 1024 * 1024
  const whole = await post(host.functionsOrigin, { body: { size: limit, coding: 'gzip' } })
  assert.equal(whole.status, 200)
  assert.equal(whole.headers.get('content-encoding'), null)
  assert.ok((await whole.text()) === 'x'.repeat(limit))
  const past = await post(host.functionsOrigin, { body: { size: limit + 1, coding: 'gzip' } })
  assert.equal(past.status, 502)
  assert.deepEqual(await past.json(), { message: 'Preview service unavailable' })
  for (const coding of ['br', 'zstd']) {
    assert.equal(await (await post(host.functionsOrigin, { body: { size: 64, coding } })).text(), 'x'.repeat(64), coding)
  }
  assert.deepEqual(outcomes.map(outcome => outcome.status), [200, 502, 200, 200])
})

// A function's answer stream may take forever to stop. The host answers without waiting for it,
// and reports a stream that fails to stop apart from the answer.
test('a page gets 502 at once for a redirect or an oversized answer whose stream never stops', { timeout: 10_000 }, async t => {
  const faults = []
  t.mock.method(console, 'error', line => faults.push(line))
  const module = `
    export default () => async request => {
      const kind = await request.text()
      let sent = false
      const body = new ReadableStream({
        pull(controller) {
          if (kind !== 'oversized' || sent) return new Promise(() => {})
          sent = true
          controller.enqueue(new Uint8Array(4 * 1024 * 1024 + 1))
        },
        cancel() {
          if (kind === 'failing') throw new Error('synthetic cancel failure')
          return new Promise(() => {})
        },
      })
      return kind === 'oversized' ? new Response(body) : new Response(body, { status: 302, headers: { location: '/elsewhere' } })
    }
  `
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  for (const kind of ['redirect', 'oversized', 'failing']) {
    const response = await post(host.functionsOrigin, { body: kind })
    assert.equal(response.status, 502, kind)
    assert.deepEqual(await response.json(), { message: 'Preview service unavailable' })
  }
  assert.deepEqual(outcomes.map(outcome => outcome.status), [502, 502, 502])
  assert.deepEqual(faults, ['The reference host could not stop a function answer.'])
})

test('a page gets 502 for a function answer that does not end within the deadline', { timeout: 10_000 }, async t => {
  const module = `
    export default () => () => new Response(new ReadableStream({
      start(controller) { controller.enqueue(new TextEncoder().encode('partial')) },
      pull() { return new Promise(() => {}) },
    }))
  `
  const { host, outcomes } = await start(t, await fixture(t, { module }), { pageAnswerTimeout: 200 })
  const response = await post(host.functionsOrigin)
  assert.equal(response.status, 502)
  assert.deepEqual(await response.json(), { message: 'Preview service unavailable' })
  assert.deepEqual(outcomes.map(outcome => outcome.status), [502])
})

// A stream that hands out chunks at once resolves each read as a microtask. The host yields to
// the event loop as it reads, so the deadline still ends a stream of empty chunks.
test('a page gets 502 at its deadline for a function answer of endless empty chunks', { timeout: 10_000 }, async t => {
  const module = `
    export default () => async request => (await request.text()) === 'empty'
      ? new Response(new ReadableStream({ pull(controller) { controller.enqueue(new Uint8Array(0)) } }))
      : new Response('served')
  `
  const { host, outcomes } = await start(t, await fixture(t, { module }), { pageAnswerTimeout: 300 })
  const empty = await post(host.functionsOrigin, { body: 'empty' })
  assert.equal(empty.status, 502)
  assert.deepEqual(await empty.json(), { message: 'Preview service unavailable' })
  assert.equal(await (await post(host.functionsOrigin, { body: 'other' })).text(), 'served')
  assert.deepEqual(outcomes.map(outcome => outcome.status), [502, 200])
})

// The same holds for a stream of one-byte chunks, which would otherwise hold the process until
// 4 MiB: while it streams, the host serves other calls, and its deadline ends it.
test('a page gets 502 at its deadline for an answer of endless one-byte chunks, and other calls are served meanwhile', { timeout: 30_000 }, async t => {
  const module = `
    export default () => async request => (await request.text()) === 'bytes'
      ? new Response(new ReadableStream({ pull(controller) { controller.enqueue(new Uint8Array(1)) } }))
      : new Response('served')
  `
  const { host, outcomes } = await start(t, await fixture(t, { module }), { pageAnswerTimeout: 1_000 })
  const started = performance.now()
  let settled = false
  const bytes = post(host.functionsOrigin, { body: 'bytes' }).finally(() => { settled = true })
  assert.equal(await (await post(host.functionsOrigin, { body: 'other' })).text(), 'served')
  assert.equal(settled, false)
  assert.equal((await bytes).status, 502)
  assert.ok(performance.now() - started < 3_000, String(performance.now() - started))
  assert.deepEqual(outcomes.map(outcome => outcome.status), [200, 502])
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
  for (const path of ['/api/functions/register-business', route + '?unexpected=true', '/functions/other', route + '/']) {
    const response = await post(host.functionsOrigin, { path })
    assert.equal(response.status, 404, path)
    assert.equal(await response.text(), 'Not Found')
  }
  assert.equal(globalThis.referenceCalls.length, 0)
  // A path the bundle does not declare is a request value, so the outcome does not repeat it.
  assert.deepEqual(outcomes, [
    { function: null, caller: 'page', status: 404 },
    { function: null, caller: 'page', status: 404 },
    { function: null, caller: 'page', status: 404 },
    { function: null, caller: 'page', status: 404 },
  ])
})

function send(origin, method, path = route) {
  return new Promise((resolve, reject) => {
    const sent = httpRequest(origin + path, { method }, response => {
      response.resume()
      response.on('end', () => resolve(response.statusCode))
    })
    sent.on('error', reject)
    sent.end()
  })
}

test('the host answers any other method with 405 and one outcome', async t => {
  const { host, outcomes } = await start(t, await fixture(t))
  for (const method of ['GET', 'HEAD', 'PUT', 'TRACE']) {
    assert.equal(await send(host.functionsOrigin, method), 405, method)
  }
  assert.equal(globalThis.referenceCalls.length, 0)
  assert.deepEqual(outcomes, Array(4).fill({ function: 'register-business', caller: 'page', status: 405 }))
})

test('a page call without one bearer is refused before the function runs', async t => {
  const { host, outcomes } = await start(t, await fixture(t))
  for (const authorization of [null, 'Bearer a, Bearer b', 'Basic c3ludGhldGlj']) {
    const response = await post(host.functionsOrigin, { authorization })
    assert.equal(response.status, 401, String(authorization))
    assert.equal(await response.text(), 'Caller required')
  }
  assert.equal(globalThis.referenceCalls.length, 0)
  assert.deepEqual(outcomes, Array(3).fill({ function: 'register-business', caller: 'page', status: 401 }))
})

// The largest body the limit admits: a JSON object of exactly 32 KiB.
const fullBody = { padding: 'x'.repeat(32_768 - '{"padding":""}'.length) }

test('a body past 32 KiB answers 413 before the function runs, at both listeners', async t => {
  const { host, outcomes } = await start(t, await fixture(t), { hostKeyFile: await keyFile(t) })
  assert.equal(JSON.stringify(fullBody).length, 32_768)
  // A page sees the rstack dev gateway's own refusal: it bounds the upload before relaying it.
  const page = await post(host.functionsOrigin, { body: 'x'.repeat(32_769) })
  assert.equal(page.status, 413)
  assert.equal(page.headers.get('content-type'), 'application/json')
  assert.deepEqual(await page.json(), { message: 'Payload too large' })
  // The Coordinator sees the rstack dev function host's own refusal.
  const coordinator = await post(host.coordinatorOrigin, { body: 'x'.repeat(40_000), authorization: 'Bearer ' + hostKey })
  assert.equal(coordinator.status, 413)
  assert.equal(await coordinator.text(), 'Payload Too Large')
  assert.deepEqual(globalThis.referenceEntered, [])
  assert.equal((await post(host.functionsOrigin, { body: fullBody })).status, 200)
  assert.equal((await post(host.coordinatorOrigin, { body: fullBody, authorization: 'Bearer ' + hostKey })).status, 200)
  assert.deepEqual(globalThis.referenceEntered, ['page', 'coordinator'])
  assert.deepEqual(outcomes, [
    { function: 'register-business', caller: 'page', status: 413 },
    { function: 'register-business', caller: 'coordinator', status: 413 },
    { function: 'register-business', caller: 'page', status: 200 },
    { function: 'register-business', caller: 'coordinator', status: 200 },
  ])
})

// A function that answers with every header it was given, and headers a browser must not get.
const echoModule = `
  export default () => async request => Response.json(Object.fromEntries(request.headers), {
    headers: {
      'set-cookie': 'session=function', 'x-function': 'internal', 'cache-control': 'public, max-age=60',
      'access-control-allow-origin': '*', etag: '"2"', 'retry-after': '5',
      traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01',
    },
  })
`
const pageHeaders = {
  authorization: 'Bearer synthetic.caller.token', 'content-type': 'application/json', accept: 'application/json',
  'if-match': '"1"', 'idempotency-key': '00000000-0000-4000-8000-000000000001', cookie: 'session=browser',
  'x-forwarded-for': '203.0.113.7', 'x-page': 'custom', origin: 'https://apply.example', 'registry-client': 'page',
}
// Headers the HTTP connection itself sets on any answer.
const transport = new Set(['connection', 'content-length', 'date', 'keep-alive', 'transfer-encoding'])

test('a page function and the browser see the headers the rstack dev gateway relays', async t => {
  const { host } = await start(t, await fixture(t, { module: echoModule }))
  const response = await fetch(host.functionsOrigin + route, { method: 'POST', headers: pageHeaders, body: '{}' })
  assert.equal(response.status, 200)
  // The request headers the gateway copies to a function, and the bearer it adds.
  const { authorization, 'content-type': type, accept, 'if-match': match, 'idempotency-key': key } = pageHeaders
  assert.deepEqual(await response.json(), {
    authorization, 'content-type': type, accept, 'if-match': match, 'idempotency-key': key,
  })
  // The answer headers the gateway keeps, and its own: no cookie, no other function header.
  assert.deepEqual(Object.fromEntries([...response.headers].filter(([name]) => !transport.has(name))), {
    'cache-control': 'no-store', 'content-type': 'application/json', etag: '"2"', 'retry-after': '5',
    traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01', 'x-content-type-options': 'nosniff',
  })
})

test('the browser gets only a well-formed trace context from a page function', async t => {
  const module = `export default () => () => new Response('', { headers: { traceparent: '00-${'0'.repeat(32)}-b7ad6b7169203331-01' } })`
  const { host } = await start(t, await fixture(t, { module }))
  const response = await post(host.functionsOrigin)
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('traceparent'), null)
})

test('a failing function answers a generic 500, and no log line holds its error text', async t => {
  const lines = []
  t.mock.method(console, 'log', line => lines.push(line))
  t.mock.method(console, 'error', line => lines.push(line))
  const root = await fixture(t)
  globalThis.referenceCalls = []
  const host = await startHost(root, await bundleDigest(root), { functionsPort: 0, pagesPort: 0 })
  t.after(host.close)
  const response = await post(host.functionsOrigin, { body: 'fail' })
  assert.equal(response.status, 500)
  assert.equal(await response.text(), 'Function unavailable')
  assert.deepEqual(lines.map(line => JSON.parse(line)), [{ function: 'register-business', caller: 'page', status: 500 }])
})

// Response.error() is a Response whose status, 0, no HTTP answer carries.
test('a function answering Response.error() gets a generic 500 on both listeners, and the outcome says so', async t => {
  const faults = []
  t.mock.method(console, 'error', line => faults.push(line))
  const module = 'export default () => () => Response.error()'
  const { host, outcomes } = await start(t, await fixture(t, { module }), { hostKeyFile: await keyFile(t) })
  for (const [origin, options] of [
    [host.functionsOrigin, {}],
    [host.coordinatorOrigin, { authorization: 'Bearer ' + hostKey }],
  ]) {
    const response = await post(origin, options)
    assert.equal(response.status, 500, origin)
    assert.equal(await response.text(), 'Function unavailable', origin)
  }
  assert.deepEqual(outcomes, [
    { function: 'register-business', caller: 'page', status: 500 },
    { function: 'register-business', caller: 'coordinator', status: 500 },
  ])
  assert.deepEqual(faults, [])
})

test('a page function redirect whose body fails answers 502, as any redirect does', async t => {
  const faults = []
  t.mock.method(console, 'error', line => faults.push(line))
  const module = `export default () => () => new Response(
    new ReadableStream({ start(controller) { controller.error(new Error('synthetic body failure')) } }),
    { status: 302, headers: { location: '/elsewhere' } },
  )`
  const { host, outcomes } = await start(t, await fixture(t, { module }))
  const response = await post(host.functionsOrigin)
  assert.equal(response.status, 502)
  assert.deepEqual(await response.json(), { message: 'Preview service unavailable' })
  assert.deepEqual(outcomes, [{ function: 'register-business', caller: 'page', status: 502 }])
  // Stopping a failed stream fails too. The host reports that alone, without the error's text.
  assert.deepEqual(faults, ['The reference host could not stop a function answer.'])
})

test('a failing outcome hook on the host leaves its own answer unchanged', async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const root = await fixture(t)
  const host = await startHost(root, await bundleDigest(root), {
    functionsPort: 0, pagesPort: 0, report: () => { throw new Error('synthetic hook failure') },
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
    functionsPort: 0, pagesPort: 0, coordinatorPort: 0, hostKeyFile: await keyFile(t),
  })
  t.after(host.close)
  await post(host.functionsOrigin)
  await post(host.functionsOrigin, { authorization: null })
  await post(host.coordinatorOrigin, { authorization: 'Bearer ' + hostKey })
  await post(host.coordinatorOrigin, { authorization: 'Bearer synthetic.caller.token' })
  assert.deepEqual(lines.map(line => JSON.parse(line)), [
    { function: 'register-business', caller: 'page', status: 200 },
    { function: 'register-business', caller: 'page', status: 401 },
    { function: 'register-business', caller: 'coordinator', status: 200 },
    { function: 'register-business', caller: 'coordinator', status: 401 },
  ])
  for (const value of ['synthetic.caller.token', hostKey, 'Harbour', 'BR-2026-001']) {
    assert.ok(!lines.join('\n').includes(value), value)
  }
})

// A function exported as a plain factory, not through defineFunction, so it sees the request
// the host hands it.
const requestModule = `
  export default () => request => Response.json({
    native: Object.getPrototypeOf(request) === Request.prototype,
    runtime: 'runtime' in request,
    headers: [...request.headers.keys()],
  })
`

test('each listener hands a function a fresh request without credential headers', async t => {
  const { host } = await start(t, await fixture(t, { module: requestModule }), { hostKeyFile: await keyFile(t) })
  const headers = { cookie: 'session=browser', 'proxy-authorization': 'Basic c3ludGhldGlj', 'x-trace': 'one' }
  const coordinator = await (await fetch(host.coordinatorOrigin + route, {
    method: 'POST', body: '{}', headers: { ...headers, authorization: 'Bearer ' + hostKey },
  })).json()
  assert.equal(coordinator.native, true)
  assert.equal(coordinator.runtime, false)
  assert.ok(coordinator.headers.includes('x-trace'))
  for (const name of ['authorization', 'cookie', 'proxy-authorization']) assert.ok(!coordinator.headers.includes(name), name)
  const page = await (await fetch(host.functionsOrigin + route, {
    method: 'POST', body: '{}', headers: { ...headers, authorization: 'Bearer synthetic.caller.token' },
  })).json()
  // fetch sends its own Accept and a content type for a string body, two of the four headers a
  // page function gets.
  assert.deepEqual(page, { native: true, runtime: false, headers: ['accept', 'authorization', 'content-type'] })
})

test('host answers carry the headers of the rstack dev part that gives them', async t => {
  const { host } = await start(t, await fixture(t), { hostKeyFile: await keyFile(t) })
  const significant = response => Object.fromEntries([...response.headers].filter(([name]) => !transport.has(name)))
  // The rstack dev function host answers the Coordinator with its text alone.
  assert.deepEqual(significant(await post(host.coordinatorOrigin, { authorization: null })),
    { 'content-type': 'text/plain;charset=UTF-8' })
  // The rstack dev gateway adds its own headers to whatever a page gets.
  assert.deepEqual(significant(await post(host.functionsOrigin, { authorization: null })), {
    'cache-control': 'no-store', 'content-type': 'text/plain;charset=UTF-8', 'x-content-type-options': 'nosniff',
  })
})

test('the Coordinator listener admits the host key and hands the function no credential', async t => {
  const { host, outcomes } = await start(t, await fixture(t), { hostKeyFile: await keyFile(t) })
  for (const authorization of [
    null, 'Bearer synthetic.caller.token', 'Bearer ' + hostKey.slice(1), 'bearer ' + hostKey, 'Bearer ' + hostKey + 'x',
  ]) {
    const response = await post(host.coordinatorOrigin, { authorization })
    assert.equal(response.status, 401, String(authorization))
    assert.equal(await response.text(), 'Caller required')
  }
  assert.equal(globalThis.referenceCalls.length, 0)
  const response = await post(host.coordinatorOrigin, { authorization: 'Bearer ' + hostKey })
  assert.equal(response.status, 200)
  assert.deepEqual(globalThis.referenceCalls, [{
    caller: 'coordinator', path: route, authorization: null, body: JSON.stringify(submission),
  }])
  assert.equal((await post(host.coordinatorOrigin, { path: '/functions/other', authorization: 'Bearer ' + hostKey })).status, 404)
  assert.equal(await send(host.coordinatorOrigin, 'GET'), 404)
  assert.equal(outcomes.at(-3).status, 200)
  // The key stays in the host's memory, never in the environment.
  assert.ok(!Object.values(process.env).some(value => value?.includes(hostKey)))
})

test('a Coordinator-only function answers the Coordinator and never a page', async t => {
  const root = await fixture(t, { manifest: manifestFor(['register-business'], ['check-business']) })
  const { host } = await start(t, root, { hostKeyFile: await keyFile(t) })
  const page = await post(host.functionsOrigin, { path: '/functions/check-business' })
  assert.equal(page.status, 404)
  assert.equal(globalThis.referenceCalls.length, 0)
  const coordinator = await post(host.coordinatorOrigin, { path: '/functions/check-business', authorization: 'Bearer ' + hostKey })
  assert.equal(coordinator.status, 200)
  assert.equal(globalThis.referenceCalls[0].caller, 'coordinator')
})

test('without a key file the host opens no Coordinator listener', async t => {
  const { host } = await start(t, await fixture(t))
  assert.equal(host.coordinatorOrigin, undefined)
  const root = await fixture(t, { manifest: manifestFor(['register-business'], ['check-business']) })
  await assert.rejects(
    startHost(root, await bundleDigest(root), { functionsPort: 0, pagesPort: 0 }),
    /Coordinator-only functions\. Give the host its function host key file\./,
  )
})

test('the key file is a regular file', async t => {
  const root = await fixture(t)
  const digest = await bundleDigest(root)
  const folder = await mkdtemp(join(tmpdir(), 'reference-host-key-'))
  t.after(() => rm(folder, { recursive: true }))
  const fifo = join(folder, 'fifo')
  execFileSync('mkfifo', [fifo])
  for (const path of [folder, fifo]) {
    await assert.rejects(startHost(root, digest, { hostKeyFile: path }), /Use a regular function host key file\./, path)
  }
})

test('the key file is an absolute path holding one well-formed key', async t => {
  const root = await fixture(t)
  const digest = await bundleDigest(root)
  await assert.rejects(startHost(root, digest, { hostKeyFile: 'function-host-key' }), /absolute function host key file/)
  for (const contents of ['short\n', hostKey + '\n\n', 'Bearer ' + hostKey, 'k'.repeat(300)]) {
    await assert.rejects(
      startHost(root, digest, { hostKeyFile: await keyFile(t, contents) }),
      /Expected one function host key/,
      contents.slice(0, 10),
    )
  }
})

test('a function without a defineFunction binding is refused at start', async t => {
  for (const module of ['export const prepare = value => value', 'export default () => "not a handler"', 'throw new Error("never")']) {
    const root = await fixture(t, { module })
    await assert.rejects(
      startHost(root, await bundleDigest(root), { functionsPort: 0, pagesPort: 0 }),
      /Cannot initialize function register-business\. Export the generated defineFunction binding\./,
    )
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

test('the manifest names distinct, well-formed functions that match its preview selection', async t => {
  const valid = manifestFor(['register-business'], ['check-business'])
  for (const [name, change] of [
    ['no product', manifest => { delete manifest.product }],
    ['product id', manifest => { manifest.product.id = '../businesses' }],
    ['no preview', manifest => { delete manifest.preview }],
    ['uppercase name', manifest => { manifest.functions[0] = 'Register'; manifest.preview.functions[0] = 'Register' }],
    ['duplicate name', manifest => { manifest.functions.push('register-business') }],
    ['not selected', manifest => { manifest.functions.push('other') }],
    ['not compiled', manifest => { manifest.preview.functions.push('other') }],
    ['page and Coordinator', manifest => { manifest.preview.coordinatorFunctions.push('register-business') }],
    ['coordinator list', manifest => { manifest.preview.coordinatorFunctions = 'check-business' }],
    ['null Coordinator list', manifest => {
      manifest.preview.coordinatorFunctions = null
      manifest.functions = ['register-business']
    }],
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
  const pages = ['check.html', 'confirmation.html', 'service.css', 'app.js', 'assets/govbb.css', 'assets/LICENSE-XStack', 'notes.txt']
  const manifest = manifestFor(['renew'], undefined, '/check.html')
  const { host } = await start(t, await fixture(t, { manifest, pages }))
  const page = await fetch(host.pagesOrigin)
  assert.equal(await page.text(), 'check.html')
  assert.equal(page.headers.get('content-type'), 'text/html; charset=utf-8')
  for (const [path, type] of [
    ['/check.html', 'text/html; charset=utf-8'], ['/confirmation.html', 'text/html; charset=utf-8'],
    ['/assets/govbb.css', 'text/css; charset=utf-8'], ['/app.js', 'text/javascript; charset=utf-8'],
  ]) {
    const response = await fetch(host.pagesOrigin + path)
    assert.equal(response.status, 200, path)
    assert.equal(response.headers.get('content-type'), type, path)
    assert.equal(await response.text(), path.slice(1), path)
  }
  // rstack dev serves only files of a known type, so neither does the host.
  for (const path of ['/index.html', '/assets/LICENSE-XStack', '/notes.txt', '/assets', '/assets/']) {
    assert.equal((await fetch(host.pagesOrigin + path)).status, 404, path)
  }
})

test('the preview page is a local HTML file the bundle holds', async t => {
  for (const page of ['check.html', '/../check.html', '/check.htm', '/.check.html', null]) {
    const root = await fixture(t, { manifest: manifestFor(['renew'], undefined, page), pages: ['check.html'] })
    await assert.rejects(bundleDigest(root), /Use a preview bundle from rstack dev export-preview\./, String(page))
  }
  const root = await fixture(t, { manifest: manifestFor(['renew'], undefined, '/missing.html'), pages: ['check.html'] })
  await assert.rejects(bundleDigest(root), { code: 'ENOENT' })
  // A page the bundle holds under a path segment longer than the host serves, which would
  // answer 404 at /. The rstack dev gateway refuses to start without its page too.
  const long = 'a'.repeat(129) + '.html'
  const unserved = await fixture(t, { manifest: manifestFor(['renew'], undefined, '/' + long), pages: [long] })
  await assert.rejects(bundleDigest(unserved), /The preview page is a file the host does not serve\./)
})

test('refuses changed bundles before importing function code', async t => {
  const root = await fixture(t)
  const expected = await bundleDigest(root)
  await writeFile(join(root, 'functions/register-business.mjs'), 'throw new Error("never import this")')
  await assert.rejects(startHost(root, expected), /bundle digest differs/)
})

test('pins the digest rstack dev export-preview prints for the same bundle', async () => {
  // crates/registry-rstack-dev/src/preview_export.rs pins the same value for this fixture.
  const fixture = fileURLToPath(new URL('./bundle', import.meta.url))
  assert.equal(await bundleDigest(fixture), '4156a7e44cde4dbb78af14ee722dffcdfd9388f7b70400bdd124ad935f44e2a4')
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
  const host = await startHost(root, expected, { functionsPort: 0, pagesPort: 0 })
  t.after(() => host.close())
  await writeFile(join(root, 'project/web/dist/index.html'), 'replacement')
  assert.equal(await (await fetch(host.pagesOrigin)).text(), 'index.html')
})

test('runs the function bytes verified at startup after the file changes', async t => {
  const root = await fixture(t)
  const { host } = await start(t, root)
  await writeFile(join(root, 'functions/register-business.mjs'), 'export default () => () => new Response("replaced")')
  assert.deepEqual(await (await post(host.functionsOrigin)).json(), { received: submission })
})

test('each function loads under its own file in the bundle, as rstack dev loads it', async t => {
  const module = `
    import { fileURLToPath } from 'node:url'
    let calls = 0
    export default () => () => Response.json({ path: fileURLToPath(import.meta.url), calls: ++calls })
  `
  // Two functions with the same bytes are two modules, with their own state.
  const root = await fixture(t, { module, manifest: manifestFor(['first', 'second']) })
  const { host } = await start(t, root)
  const call = async name => (await post(host.functionsOrigin, { path: '/functions/' + name })).json()
  const functions = join(await realpath(root), 'functions')
  assert.deepEqual(await call('first'), { path: join(functions, 'first.mjs'), calls: 1 })
  assert.deepEqual(await call('first'), { path: join(functions, 'first.mjs'), calls: 2 })
  assert.deepEqual(await call('second'), { path: join(functions, 'second.mjs'), calls: 1 })
})

test('a function imports no other bundle file, at start or during a call', async t => {
  const helper = 'export const loaded = true\n'
  const atStart = await fixture(t, { module: `import './helper.mjs'\nexport default () => () => new Response('')` })
  await writeFile(join(atStart, 'functions', 'helper.mjs'), helper)
  await assert.rejects(
    startHost(atStart, await bundleDigest(atStart), { functionsPort: 0, pagesPort: 0 }),
    /A function imports a module other than a Node builtin\./,
  )
  const duringCall = await fixture(t, {
    module: `export default () => async () => Response.json(await import('./helper.mjs'))`,
  })
  await writeFile(join(duringCall, 'functions', 'helper.mjs'), helper)
  const { host, outcomes } = await start(t, duringCall)
  assert.equal((await post(host.functionsOrigin)).status, 500)
  assert.deepEqual(outcomes, [{ function: 'register-business', caller: 'page', status: 500 }])
})

// The process keeps every module it imported. Each host loads its functions under a module
// identity of its own, so nothing imported earlier from the same file stands in for its bytes.
test('a host runs the bytes it checked, whatever the process imported from the same file', async t => {
  const version = tag => `export default () => () => new Response('${tag}')`
  // The entry, imported before any host starts.
  const imported = await fixture(t, { module: version('imported') })
  await import(pathToFileURL(join(await realpath(imported), 'functions/register-business.mjs')).href)
  await writeFile(join(imported, 'functions/register-business.mjs'), version('checked'))
  const { host } = await start(t, imported)
  assert.equal(await (await post(host.functionsOrigin)).text(), 'checked')
  // Two hosts serving bundles at the same path, each with its own bytes.
  const shared = await fixture(t, { module: version('first') })
  const first = await start(t, shared)
  await writeFile(join(shared, 'functions/register-business.mjs'), version('second'))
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
      module: `export default () => async () => Response.json(await import('${specifier}'))`,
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
  const module = `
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
    export default () => async request => Response.json(await attempt(loads[await request.text()]))
  `
  await writeFile(join(root, 'functions/register-business.mjs'), module)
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
  const module = `
    import { createRequire } from 'node:module'
    const load = createRequire(${JSON.stringify(pathToFileURL(join(outside, 'parent.cjs')).href)})
    export default () => async request => {
      try {
        load(await request.text())
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }
  `
  await writeFile(join(root, 'functions/register-business.mjs'), module)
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
  const module = `
    import { createRequire } from 'node:module'
    const loaders = {
      import: url => import(url),
      require: createRequire(${JSON.stringify(pathToFileURL(join(outside, 'parent.cjs')).href)}),
    }
    export default () => async request => {
      const other = import.meta.url.replace('/first.mjs?', '/second.mjs?')
      try {
        await loaders[await request.text()](other)
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }
  `
  const { host } = await start(t, await fixture(t, { module, manifest: manifestFor(['first', 'second']) }))
  const call = async body => (await post(host.functionsOrigin, { path: '/functions/first', body })).json()
  assert.equal(await call('import'), 'A function imports a module other than a Node builtin.')
  assert.equal(await call('require'), 'A function imports a bundle file the host did not check.')
})

// The host imports each entry for itself, so a loader made from the host's own URL is the one
// parent the entry shortcut admits. Each entry has an identity of its own, so a function cannot
// derive another's entry URL from its own.
test('a function cannot derive another function\'s entry URL through a loader on the host', async t => {
  const hostUrl = new URL('../host.mjs', import.meta.url).href
  const module = `
    import { createRequire } from 'node:module'
    export default () => async () => {
      try {
        createRequire(${JSON.stringify(hostUrl)})(import.meta.url.replace('/first.mjs?', '/second.mjs?'))
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }
  `
  const { host } = await start(t, await fixture(t, { module, manifest: manifestFor(['first', 'second']) }))
  const answer = await post(host.functionsOrigin, { path: '/functions/first' })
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
  const module = `
    import { createRequire } from 'node:module'
    const load = createRequire(${JSON.stringify(pathToFileURL(join(outside, 'parent.cjs')).href)})
    export default () => async request => {
      try {
        load(await request.text())
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }
  `
  await writeFile(join(root, 'functions/register-business.mjs'), module)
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
  const module = `
    import { createRequire } from 'node:module'
    const load = createRequire(${JSON.stringify(pathToFileURL(join(outside, 'parent.cjs')).href)})('./loader.cjs')
    export default () => async request => {
      try {
        await load(await request.text())
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }
  `
  await writeFile(join(root, 'functions/register-business.mjs'), module)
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
  const module = `
    import { createRequire } from 'node:module'
    const load = createRequire(${JSON.stringify(pathToFileURL(join(outside, 'parent.cjs')).href)})
    export default () => async () => {
      try {
        load('reference-helper')
        return Response.json('loaded')
      } catch (error) {
        return Response.json(error.message)
      }
    }
  `
  await writeFile(join(root, 'functions/register-business.mjs'), module)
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
  const module = `
    export default async () => {
      globalThis.referenceArrived += 1
      await globalThis.referenceGate
      return () => new Response(new URL(import.meta.url).pathname.split('/').pop())
    }
  `
  const root = await fixture(t, { module, manifest: manifestFor(['first', 'second']) })
  let release
  globalThis.referenceGate = new Promise(resolve => { release = resolve })
  globalThis.referenceArrived = 0
  t.after(() => { delete globalThis.referenceGate })
  const starting = [start(t, root), start(t, root)]
  // Both hosts wait in their first function's factory, with their hooks registered.
  for (let tries = 0; globalThis.referenceArrived < 2 && tries < 500; tries += 1) {
    await new Promise(resolve => setTimeout(resolve, 5))
  }
  assert.equal(globalThis.referenceArrived, 2)
  release()
  for (const { host } of await Promise.all(starting)) {
    for (const name of ['first', 'second']) {
      assert.equal(await (await post(host.functionsOrigin, { path: '/functions/' + name })).text(), name + '.mjs')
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
