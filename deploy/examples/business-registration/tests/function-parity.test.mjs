// The reference host and the rstack dev function host answer the same calls alike, so the
// two cannot drift. Both serve one exported bundle against one stub BReg: the dev host
// through the client package's own startFunctionHost, the way its run.mjs prepares each
// function, and the reference host through its page and Coordinator listeners. A page call
// also goes through the rstack dev gateway, which a browser reaches in rstack dev, and
// straight to the reference host's page listener, which Session's relay reaches in Compose.
import assert from 'node:assert/strict'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { bundleDigest, startHost } from '../host.mjs'
import { clientPackage, permitReviewBundle, probeHeaders, stubBreg, transportHeaders } from './service-bundle.mjs'

const skip = !clientPackage && 'Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.'
const hostKey = 'synthetic-function-host-key-0123456789abcdef'
const person = 'Bearer synthetic.person.token'
const application = { applicationId: 'application-1', revisionId: 'revision-1', activity: 'Night roadworks', site: 'Harbour road' }
const json = body => JSON.stringify(body)

// Each case: the caller kind, the function, the body and, for a refused caller, its bearer.
const cases = [
  ['page', 'assess-permit', json({ activity: 'Night roadworks', site: 'Harbour road' })],
  ['page', 'assess-permit', json({ activity: 'Fence repair', site: 'Back garden' })],
  ['page', 'assess-permit', json({ activity: 'x'.repeat(161), site: 'Harbour road' })],
  ['page', 'assess-permit', 'not JSON'],
  ['page', 'assess-permit', json({ activity: 'Fence repair' }), null],
  ['page', 'list-records', '{}'],
  ['page', 'unknown', '{}'],
  // A Coordinator-only function, which a page never reaches.
  ['page', 'digest-application', json(application)],
  ['coordinator', 'digest-application', json(application)],
  ['coordinator', 'digest-application', json({ ...application, revisionId: '' })],
  ['coordinator', 'assess-permit', json({ activity: 'Road closure', site: 'Harbour road' })],
  ['coordinator', 'list-records', '{}'],
  ['coordinator', 'unknown', '{}'],
  ['coordinator', 'digest-application', json(application), person],
  ['coordinator', 'digest-application', json(application), null],
]

let scratch
let breg
let reference
let development
let gateway

before(async () => {
  if (skip) return
  scratch = await mkdtemp(join(tmpdir(), 'reference-parity-'))
  const { bundle, manifest } = await permitReviewBundle(scratch)
  breg = await stubBreg()
  const keyFile = join(scratch, 'function-host-key')
  await writeFile(keyFile, hostKey + '\n', { mode: 0o600 })
  reference = await startHost(bundle, await bundleDigest(bundle), {
    functionsPort: 0, pagesPort: 0, coordinatorPort: 0, hostKeyFile: keyFile, bregOrigin: breg.origin, report: () => {},
  })

  // The rstack dev side, prepared as clients/typescript/preview/run.mjs prepares it, from its
  // own copy of the bundle, so neither host shares the other's modules.
  const devBundle = join(scratch, 'development-bundle')
  await cp(bundle, devBundle, { recursive: true })
  const preview = pathToFileURL(join(clientPackage, 'preview') + '/')
  const { functionHostAuthorizer, startFunctionHost } = await import(new URL('host.mjs', preview).href)
  const { previewPolicy, startPreviewGateway } = await import(new URL('gateway.mjs', preview).href)
  const products = Object.freeze({ [manifest.product.id]: Object.freeze({ baseUrl: breg.origin }) })
  const handlers = new Map()
  for (const name of manifest.functions) {
    const { default: createHandler } = await import(pathToFileURL(join(devBundle, 'functions', name + '.mjs')).href)
    handlers.set(name, await createHandler({ products }))
  }
  development = await startFunctionHost(handlers, {
    authorize: functionHostAuthorizer(hostKey),
    coordinatorOnly: previewPolicy(manifest.preview).coordinatorFunctions,
  })
  gateway = await startPreviewGateway({
    port: 0, productId: manifest.product.id, profile: manifest.product.profile, breg: breg.origin,
    authorization: async () => person, application: development.origin, functionKey: hostKey,
    publicDirectory: join(devBundle, manifest.staticOutput), preview: manifest.preview,
  })
  assert.deepEqual(JSON.parse(await readFile(join(bundle, 'manifest.json'), 'utf8')).preview.coordinatorFunctions, ['digest-application'])
})

after(async () => {
  await gateway?.close()
  await reference?.close()
  await development?.close()
  await breg?.close()
  if (scratch) await rm(scratch, { recursive: true })
})

// Headers the HTTP connection itself sets on any answer.
const transport = new Set(['connection', 'content-length', 'date', 'keep-alive', 'transfer-encoding'])
const significant = response => Object.fromEntries([...response.headers].filter(([name]) => !transport.has(name)))

// The answer and the BReg calls one call makes on one host.
async function answer(origin, name, body, headers, path = '/functions/' + name) {
  const before = breg.calls.length
  const response = await fetch(origin + path, {
    method: 'POST', body, headers: { 'content-type': 'application/json', ...headers },
  })
  return { status: response.status, body: await response.text(), headers: significant(response), breg: breg.calls.slice(before) }
}

// rstack dev's gateway relays a page call with the person's bearer and names the run key in
// its own header. Session's gateway relays it to the reference host's page listener with the
// person's bearer alone. The Coordinator presents the key as its bearer to either host.
// One host at a time, so each answer's BReg calls are its own.
async function both(caller, name, body, refused) {
  const bearer = refused === undefined ? (caller === 'page' ? person : 'Bearer ' + hostKey) : refused
  const authorization = bearer === null ? {} : { authorization: bearer }
  if (caller === 'page') {
    return [
      await answer(development.origin, name, body, { ...authorization, 'x-registry-preview-function': hostKey }),
      await answer(reference.functionsOrigin, name, body, authorization),
    ]
  }
  return [
    await answer(development.origin, name, body, authorization),
    await answer(reference.coordinatorOrigin, name, body, authorization),
  ]
}

test('each call answers alike on the rstack dev function host and the reference host', { skip }, async () => {
  const seen = new Set()
  for (const [caller, name, body, refused] of cases) {
    const label = [caller, name, body.slice(0, 40), refused].join(' ')
    const [dev, ref] = await both(caller, name, body, refused)
    // The page listener answers with the rstack dev gateway's headers, compared through the
    // gateway below.
    if (caller === 'page') for (const answer of [dev, ref]) delete answer.headers
    assert.deepEqual(ref, dev, label)
    seen.add(dev.status)
  }
  // The cases reach every answer class both hosts give.
  assert.deepEqual([...seen].sort(), [200, 400, 401, 403, 404])
})

const fullBody = json({ padding: 'x'.repeat(32_768 - '{"padding":""}'.length) })
const pageHeaders = {
  'content-type': 'application/json', accept: 'application/json', 'if-match': '"1"',
  'idempotency-key': '00000000-0000-4000-8000-000000000001', cookie: 'session=browser',
  'proxy-authorization': 'Basic c3ludGhldGlj', 'x-forwarded-for': '203.0.113.7', 'x-page': 'custom',
  'registry-client': 'page', 'sec-fetch-site': 'same-origin',
}

// What the browser sees of one page call: the status, the body, the answer headers and the
// BReg calls it made.
async function seen(url, headers, body) {
  const before = breg.calls.length
  const response = await fetch(url, { method: 'POST', headers, body })
  return {
    status: response.status,
    body: await response.text(),
    headers: significant(response),
    breg: breg.calls.slice(before),
  }
}

test('a page call answers alike through the rstack dev gateway and on the reference page listener', { skip }, async () => {
  const statuses = new Set()
  for (const [name, body] of [
    ['echo-request', '{}'],
    ['assess-permit', json({ activity: 'Night roadworks', site: 'Harbour road' })],
    ['assess-permit', 'not JSON'],
    ['list-records', fullBody],
    ['list-records', json({ padding: 'x'.repeat(40_000) })],
  ]) {
    const dev = await seen(gateway.origin + '/api/functions/' + name, { ...pageHeaders, origin: gateway.origin }, body)
    // Session's relay adds the person's bearer.
    const ref = await seen(reference.functionsOrigin + '/functions/' + name,
      { ...pageHeaders, origin: 'https://apply.example', authorization: person }, body)
    assert.deepEqual(ref, dev, name + ' ' + body.slice(0, 20))
    statuses.add(dev.status)
  }
  assert.deepEqual([...statuses].sort(), [200, 400, 413])
})

test('a page function sees the same headers on both hosts, and the browser no cookie', { skip }, async () => {
  const dev = await seen(gateway.origin + '/api/functions/echo-request', { ...pageHeaders, origin: gateway.origin }, '{}')
  const ref = await seen(reference.functionsOrigin + '/functions/echo-request',
    { ...pageHeaders, origin: 'https://apply.example', authorization: person }, '{}')
  const { accept, 'content-type': type, 'if-match': match, 'idempotency-key': key } = pageHeaders
  for (const answer of [dev, ref]) {
    assert.deepEqual(JSON.parse(answer.body), { accept, 'content-type': type, 'if-match': match, 'idempotency-key': key })
    assert.deepEqual(answer.headers, {
      'cache-control': 'no-store', 'content-type': 'application/json', etag: '"2"', 'retry-after': '5',
      traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01', 'x-content-type-options': 'nosniff',
    })
  }
  assert.ok(probeHeaders.includes('cookie'))
})

// One POST over plain HTTP, so the request carries only the headers named here: fetch adds an
// Accept of its own.
function rawPost(url, headers, body) {
  return new Promise((resolve, reject) => {
    const sent = httpRequest(url, { method: 'POST', headers: { ...headers, 'content-length': Buffer.byteLength(body) } },
      response => {
        const chunks = []
        response.on('data', chunk => chunks.push(chunk))
        response.on('end', () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString() }))
        response.on('error', reject)
      })
    sent.on('error', reject)
    sent.end(body)
  })
}

test('a page call without Accept or a content type reaches the function alike', { skip }, async () => {
  const dev = await rawPost(gateway.origin + '/api/functions/echo-request',
    { origin: gateway.origin, 'registry-client': 'page' }, '{}')
  const ref = await rawPost(reference.functionsOrigin + '/functions/echo-request', { authorization: person }, '{}')
  assert.deepEqual([ref.status, dev.status], [200, 200])
  assert.deepEqual(JSON.parse(ref.body), JSON.parse(dev.body))
  // rstack dev's transport fills Accept and gives the body no content type.
  assert.deepEqual(JSON.parse(ref.body), { accept: '*/*' })
})

// rstack dev's transport to its function host, Node's fetch, adds headers of its own beyond the
// four application headers. The reference host passes none of them.
test('only rstack dev hands a page function its HTTP client\'s own headers', { skip }, async () => {
  const dev = await seen(gateway.origin + '/api/functions/transport-headers', { ...pageHeaders, origin: gateway.origin }, '{}')
  const ref = await seen(reference.functionsOrigin + '/functions/transport-headers', { ...pageHeaders, authorization: person }, '{}')
  assert.deepEqual(transportHeaders, ['accept-encoding', 'accept-language', 'sec-fetch-mode', 'user-agent'])
  assert.deepEqual(JSON.parse(dev.body),
    { 'accept-encoding': 'gzip, deflate', 'accept-language': '*', 'sec-fetch-mode': 'cors', 'user-agent': 'node' })
  assert.deepEqual(JSON.parse(ref.body), {})
})

test('a page function redirect or empty answer answers alike', { skip }, async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const answered = []
  for (const status of [204, 205, 300, 301, 302, 303, 304, 307, 308]) {
    const body = json({ status })
    const browser = await seen(gateway.origin + '/api/functions/redirect-answer', { ...pageHeaders, origin: gateway.origin }, body)
    const ref = await seen(reference.functionsOrigin + '/functions/redirect-answer', { ...pageHeaders, authorization: person }, body)
    assert.deepEqual(ref, browser, String(status))
    answered.push(ref.status)
  }
  // fetch refuses a redirect status when it may not follow it, so the rstack dev gateway
  // answers 502 for each.
  assert.deepEqual(answered, [204, 205, 300, 502, 502, 502, 304, 502, 502])
  assert.deepEqual(logged.mock.calls.map(call => call.arguments), Array(5).fill(['The preview could not complete a request.']))
})

test('each host loads a function as its own file in the bundle', { skip }, async () => {
  const [dev, ref] = await both('page', 'module-file', '{}')
  assert.deepEqual(ref.body, dev.body)
  assert.deepEqual(JSON.parse(ref.body), { protocol: 'file:', file: 'functions/module-file.mjs' })
})

test('an error that escapes a function answers a generic 500 alike', { skip }, async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const [dev, ref] = await both('page', 'fail-always', '{}')
  delete dev.headers
  delete ref.headers
  assert.deepEqual(ref, dev)
  assert.deepEqual([ref.status, ref.body], [500, 'Function unavailable'])
  const browser = await seen(gateway.origin + '/api/functions/fail-always', { ...pageHeaders, origin: gateway.origin }, '{}')
  assert.deepEqual(await seen(reference.functionsOrigin + '/functions/fail-always', { ...pageHeaders, authorization: person }, '{}'),
    browser)
  // The rstack dev function host logs its own line for each failure; the reference host
  // reports the status in its outcome line instead.
  assert.deepEqual(logged.mock.calls.map(call => call.arguments),
    Array(2).fill(['A preview function could not complete its request.']))
})

// The rstack dev gateway reads at most 4 MiB of a function's answer and answers 502 past it.
const answerLimit = 4 * 1024 * 1024

test('a page function answer past 4 MiB answers 502 alike', { skip }, async t => {
  const logged = t.mock.method(console, 'error', () => {})
  // A whole answer at the limit stays out of a failure message: its length stands in.
  const sized = answer => ({ ...answer, body: answer.body.length > 1024 ? answer.body.length : answer.body })
  for (const [size, status] of [[answerLimit, 200], [answerLimit + 1, 502]]) {
    const body = json({ size })
    const browser = await seen(gateway.origin + '/api/functions/sized-answer', { ...pageHeaders, origin: gateway.origin }, body)
    const ref = await seen(reference.functionsOrigin + '/functions/sized-answer', { ...pageHeaders, authorization: person }, body)
    assert.deepEqual(sized(ref), sized(browser), String(size))
    assert.equal(ref.status, status, String(size))
  }
  // The rstack dev gateway logs its own line for the refused answer; the reference host
  // reports the status in its outcome line instead.
  assert.deepEqual(logged.mock.calls.map(call => call.arguments), [['The preview could not complete a request.']])
})

// The rstack dev gateway's HTTP client decodes the content codings it supports before the
// 4 MiB limit applies, and passes an answer naming any other coding as it is.
test('a page function answer with content codings answers alike', { skip }, async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const sized = answer => ({ ...answer, body: answer.body.length > 1024 ? answer.body.length : answer.body })
  const answered = []
  for (const call of [
    { size: 64, codings: 'gzip' },
    { size: 64, codings: 'x-gzip' },
    { size: 64, codings: 'deflate' },
    { size: 64, codings: 'deflate', raw: true },
    { size: 64, codings: 'gzip, deflate' },
    { size: 64, codings: 'GZIP' },
    { size: 64, codings: 'compress' },
    { size: 64, codings: 'gzip, compress' },
    { size: 64, codings: 'gzip', corrupt: true },
    { size: answerLimit, codings: 'gzip' },
    { size: answerLimit + 1, codings: 'gzip' },
  ]) {
    const body = json(call)
    const browser = await seen(gateway.origin + '/api/functions/encoded-answer', { ...pageHeaders, origin: gateway.origin }, body)
    const ref = await seen(reference.functionsOrigin + '/functions/encoded-answer', { ...pageHeaders, authorization: person }, body)
    assert.deepEqual(sized(ref), sized(browser), body)
    answered.push(ref.status)
  }
  assert.deepEqual(answered, [200, 200, 200, 200, 200, 200, 200, 200, 502, 200, 502])
  // The rstack dev gateway logs its own line for each refused answer; the reference host
  // reports the status in its outcome line instead.
  assert.deepEqual(logged.mock.calls.map(call => call.arguments), Array(2).fill(['The preview could not complete a request.']))

  // The reference host reads an answer whole before it decodes it, so it refuses one whose
  // encoded bytes pass 4 MiB, where rstack dev decodes as it reads.
  const body = json({ size: answerLimit - 64, codings: 'gzip', random: true })
  const browser = await seen(gateway.origin + '/api/functions/encoded-answer', { ...pageHeaders, origin: gateway.origin }, body)
  const ref = await seen(reference.functionsOrigin + '/functions/encoded-answer', { ...pageHeaders, authorization: person }, body)
  assert.deepEqual([browser.status, ref.status], [200, 502])
})

test('a bare ? is an empty query on both hosts', { skip }, async () => {
  const coordinator = { authorization: 'Bearer ' + hostKey }
  const path = '/functions/digest-application?'
  assert.deepEqual(await answer(reference.coordinatorOrigin, '', json(application), coordinator, path),
    await answer(development.origin, '', json(application), coordinator, path))
  const body = json({ activity: 'Night roadworks', site: 'Harbour road' })
  const dev = await seen(gateway.origin + '/api/functions/assess-permit?', { ...pageHeaders, origin: gateway.origin }, body)
  const ref = await seen(reference.functionsOrigin + '/functions/assess-permit?', { ...pageHeaders, authorization: person }, body)
  assert.deepEqual(ref, dev)
  assert.equal(ref.status, 200)
})

test('an oversized page body never enters the function on either host', { skip }, async () => {
  const body = json({ padding: 'x'.repeat(40_000) })
  const dev = await seen(gateway.origin + '/api/functions/list-records', { ...pageHeaders, origin: gateway.origin }, body)
  const ref = await seen(reference.functionsOrigin + '/functions/list-records', { ...pageHeaders, authorization: person }, body)
  for (const answer of [dev, ref]) {
    assert.equal(answer.status, 413)
    assert.deepEqual(JSON.parse(answer.body), { message: 'Payload too large' })
    assert.deepEqual(answer.breg, [])
  }
})

// The private listeners differ from the rstack dev function host on purpose in these calls.
// Each case pins both answers, so a change on either side shows here.
test('the private listeners differ from rstack dev only where the reference host means to', { skip }, async () => {
  // A known page function answers another method with 405 and the method it allows.
  const ref = await fetch(reference.functionsOrigin + '/functions/assess-permit', { headers: { authorization: person } })
  const dev = await fetch(development.origin + '/functions/assess-permit',
    { headers: { authorization: person, 'x-registry-preview-function': hostKey } })
  assert.deepEqual([ref.status, ref.headers.get('allow'), dev.status], [405, 'POST', 404])

  // The page listener never admits a Coordinator-only function, so it answers 404 before any
  // caller check. The rstack dev function host checks the caller first.
  const unsigned = await Promise.all([reference.functionsOrigin, development.origin].map(origin =>
    fetch(origin + '/functions/digest-application', { method: 'POST', body: json(application) })))
  assert.deepEqual(unsigned.map(response => response.status), [404, 401])

  // The reference host's Coordinator listener serves a function path only without a query.
  const query = '/functions/digest-application?attempt=1'
  const coordinator = { 'content-type': 'application/json', authorization: 'Bearer ' + hostKey }
  const queried = await Promise.all([reference.coordinatorOrigin, development.origin].map(origin =>
    fetch(origin + query, { method: 'POST', headers: coordinator, body: json(application) })))
  assert.deepEqual(queried.map(response => response.status), [404, 200])

  // The reference host refuses an oversized Coordinator body before the function runs. The
  // rstack dev function host enters the function, which answers it.
  const oversized = await both('coordinator', 'list-records', json({ padding: 'x'.repeat(40_000) }))
  assert.equal(oversized[1].status, 413)
  assert.equal(oversized[1].body, 'Payload Too Large')
  assert.notEqual(oversized[0].status, 413)
})

test('a page call reaches BReg with the person bearer on both hosts', { skip }, async () => {
  const [dev, ref] = await both('page', 'list-records', '{}')
  const expected = [['GET', '/v1/records/licences', 'licence-officer', person]]
  assert.deepEqual(dev.breg, expected)
  assert.deepEqual(ref.breg, expected)
})
