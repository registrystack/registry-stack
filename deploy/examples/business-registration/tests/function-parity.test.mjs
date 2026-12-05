// The reference host and the rstack dev function host answer the same calls alike, so the
// two cannot drift. Both serve one exported bundle against one stub BReg: the dev host
// through the client package's own startFunctionHost, the way its run.mjs prepares each
// function, and the reference host through its page and Coordinator listeners. Both sides
// speak one wire: the client package's call-pass stand-in mints each call's pass, sets its
// platform headers and runs the functions door the pass works on. A page call also goes
// through the rstack dev gateway, which a browser reaches in rstack dev, and through that
// stand-in for Session's check to the reference host's page listener, which Session's relay
// reaches in Compose.
import assert from 'node:assert/strict'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { bundleDigest, startHost } from '../host.mjs'
import {
  clientPackage, manifestTimeoutsMs, permitReviewBundle, probeHeaders, startSession, stubBreg, transportHeaders,
} from './service-bundle.mjs'

const skip = !clientPackage && 'Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.'
const hostKey = 'synthetic-function-host-key-0123456789abcdef'
// The bearer a page's own request may carry. Neither door hands it on.
const person = 'Bearer synthetic.person.token'
// The actor's own BReg credential, which each door swaps a live pass for.
const credential = 'Bearer synthetic.actor.credential'
const signedIn = { subject: 'synthetic-applicant', issuer: 'https://identity.example.test', signInKind: 'applicant' }
const publicOrigin = 'https://apply.example.test'
const application = { applicationId: 'application-1', revisionId: 'revision-1', activity: 'Night roadworks', site: 'Harbour road' }
const json = body => JSON.stringify(body)
const callIdShape = /^[0-9a-f]{32}$/u

// Each case: the caller kind, the function, the body and, for a refused Coordinator, its bearer.
// The page listener has no bearer check, so no page case is refused for its bearer: Session's
// check admits a page call before it reaches either host.
const cases = [
  ['page', 'assess-permit', json({ activity: 'Night roadworks', site: 'Harbour road' })],
  ['page', 'assess-permit', json({ activity: 'Fence repair', site: 'Back garden' })],
  ['page', 'assess-permit', json({ activity: 'x'.repeat(161), site: 'Harbour road' })],
  ['page', 'assess-permit', 'not JSON'],
  ['page', 'assess-permit', json({ activity: 'Fence repair' })],
  ['page', 'list-records', '{}'],
  ['page', 'unknown', '{}'],
  ['coordinator', 'digest-application', json(application)],
  ['coordinator', 'digest-application', json({ ...application, revisionId: '' })],
  ['coordinator', 'unknown', '{}'],
  ['coordinator', 'digest-application', json(application), person],
  ['coordinator', 'digest-application', json(application), null],
]

let scratch
let breg
let session
let devSession
let reference
let development
let gateway

// One line of a function's log, as rstack dev's run.mjs shows it.
const functionLogLine = ({ level, function: name, callId, message }) =>
  ('Function ' + name + ' call ' + (callId ?? 'without an ID') + ' [' + level + ']: ' + message)
    .replace(/rsp1_[A-Za-z0-9_-]*/gu, 'rsp1_[removed]')

before(async () => {
  if (skip) return
  scratch = await mkdtemp(join(tmpdir(), 'reference-parity-'))
  const { bundle, manifest } = await permitReviewBundle(scratch)
  breg = await stubBreg()
  session = await startSession({ manifest, breg: breg.origin, credential, person: signedIn })
  reference = await startHost(bundle, await bundleDigest(bundle), {
    functionsPort: 0, pagesPort: 0, coordinatorPort: 0, hostKeyFile: await keyFile(), publicOrigin,
    productsUrl: session.productsUrl, report: () => {},
  })

  // The rstack dev side, prepared as clients/typescript/preview/run.mjs prepares it, from its
  // own copy of the bundle, so neither host shares the other's modules. Its gateway and its
  // functions door share one set of live passes.
  const devBundle = join(scratch, 'development-bundle')
  await cp(bundle, devBundle, { recursive: true })
  const preview = pathToFileURL(join(clientPackage, 'preview') + '/')
  const { functionHostAuthorizer, startFunctionHost } = await import(new URL('host.mjs', preview).href)
  const { previewPolicy, startPreviewGateway } = await import(new URL('gateway.mjs', preview).href)
  const { createCallPasses } = await import(new URL('call-pass.mjs', preview).href)
  const { manifestFunctionLimits, machineFunctions, functionProducts } = await import(new URL('config.mjs', preview).href)
  const functionLimits = manifestFunctionLimits(manifest.preview, manifest.functions)
  const limit = 16 + Object.values(functionLimits).reduce((sum, limits) => sum + limits.concurrency.perCaller, 0)
  const passes = createCallPasses({ limit })
  devSession = await startSession({ manifest, breg: breg.origin, credential, person: signedIn, passes })
  const handlers = new Map()
  for (const { id: name, timeoutSeconds, bodyBytes } of manifest.functions) {
    const hostCall = Object.freeze({
      productsUrl: devSession.productsUrl, secrets: Object.freeze({}), bundleDigest: '',
      declarationDigest: manifest.declarationDigest, serviceId: manifest.serviceId,
      limits: Object.freeze({ timeoutSeconds, bodyBytes }),
      log: line => console.error(functionLogLine(line)), dev: Object.freeze({ showErrors: true }),
    })
    const { default: module } = await import(pathToFileURL(join(devBundle, 'functions', name + '.mjs')).href)
    handlers.set(name, { handle: request => module.handle(request, hostCall), notStarted: module.notStarted })
  }
  const timeouts = manifestTimeoutsMs(manifest)
  development = await startFunctionHost(handlers, {
    authorize: functionHostAuthorizer(hostKey),
    coordinatorOnly: previewPolicy(manifest.preview).coordinatorFunctions,
    machineFunctions: new Set(machineFunctions(manifest)),
    functionLimits,
    functionTimeouts: timeouts,
  })
  gateway = await startPreviewGateway({
    port: 0, productId: manifest.product.id, profile: manifest.product.profile, breg: breg.origin,
    authorization: async () => credential, application: development.origin, functionKey: hostKey,
    publicDirectory: join(devBundle, manifest.staticOutput), preview: manifest.preview,
    passes, functionProducts: functionProducts(manifest), functionLimits, functionTimeouts: timeouts, person: signedIn,
  })
  assert.deepEqual(JSON.parse(await readFile(join(bundle, 'manifest.json'), 'utf8')).preview.coordinatorFunctions, ['digest-application'])
})

async function keyFile() {
  const path = join(scratch, 'function-host-key')
  await writeFile(path, hostKey + '\n', { mode: 0o600 })
  return path
}

after(async () => {
  await gateway?.close()
  await reference?.close()
  await development?.close()
  await session?.close()
  await devSession?.close()
  await breg?.close()
  if (scratch) await rm(scratch, { recursive: true })
})

// Headers the HTTP connection itself sets on any answer.
const transport = new Set(['connection', 'content-length', 'date', 'keep-alive', 'transfer-encoding'])
// Each call has its own ID, so an answer names it in place of its value.
const sameCallId = value => callIdShape.test(value) ? '<call id>' : value
const significant = response => Object.fromEntries([...response.headers]
  .filter(([name]) => !transport.has(name))
  .map(([name, value]) => [name, name === 'registry-call-id' ? sameCallId(value) : value]))
const withoutCallIds = text => text.replace(/"traceId":"[0-9a-f]{32}"/gu, '"traceId":"<call id>"')

// What one call gave: the status, the body, the answer headers and the BReg calls it made.
async function seen(sending) {
  const before = breg.calls.length
  const response = await sending
  return {
    status: response.status,
    body: withoutCallIds(await response.text()),
    headers: significant(response),
    breg: breg.calls.slice(before),
  }
}

// A page call as each Session check sends it: straight to the rstack dev function host with the
// run key in the gateway's own header, and to the reference host's page listener.
const devPage = (name, init) => devSession.call(development.origin + '/functions/' + name, name,
  { ...init, headers: { ...init.headers, 'x-registry-preview-function': hostKey } })
const refPage = (name, init, below = '') => session.call(reference.functionsOrigin + '/api/functions/' + name + below, name, init)
// The Coordinator presents the key as its bearer to either host.
const coordinator = (origin, path, body, bearer) => fetch(origin + path, {
  method: 'POST', body, headers: { 'content-type': 'application/json', ...bearer === null ? {} : { authorization: bearer } },
})

// One host at a time, so each answer's BReg calls are its own.
async function both(caller, name, body, bearer = 'Bearer ' + hostKey) {
  if (caller === 'page') {
    const init = { headers: { 'content-type': 'application/json' }, body }
    return [await seen(devPage(name, init)), await seen(refPage(name, init))]
  }
  return [
    await seen(coordinator(development.origin, '/functions/' + name, body, bearer)),
    await seen(coordinator(reference.coordinatorOrigin, '/api/functions/' + name, body, bearer)),
  ]
}

test('each call answers alike on the rstack dev function host and the reference host', { skip }, async () => {
  const statuses = new Set()
  for (const [caller, name, body, bearer] of cases) {
    const label = [caller, name, body.slice(0, 40), bearer].join(' ')
    const [dev, ref] = await both(caller, name, body, bearer)
    assert.deepEqual(ref, dev, label)
    statuses.add(dev.status)
  }
  // The cases reach every answer class both hosts give alike.
  assert.deepEqual([...statuses].sort(), [200, 400, 401, 404])
})

const fullBody = json({ padding: 'x'.repeat(32_768 - '{"padding":""}'.length) })
const pageHeaders = {
  'content-type': 'application/json', accept: 'application/json', 'if-match': '"1"',
  'idempotency-key': '00000000-0000-4000-8000-000000000001', cookie: 'session=browser',
  'proxy-authorization': 'Basic c3ludGhldGlj', 'x-forwarded-for': '203.0.113.7', 'x-page': 'custom',
  'registry-client': 'page', 'sec-fetch-site': 'same-origin',
}

// What the browser sees of one page call through the rstack dev gateway, and through Session's
// check on the reference host.
const throughGateway = (name, body, headers = pageHeaders, path = '/api/functions/' + name) =>
  seen(fetch(gateway.origin + path, { method: 'POST', headers: { ...headers, origin: gateway.origin }, body, redirect: 'manual' }))
const throughSession = (name, body, headers = pageHeaders, below = '') =>
  seen(refPage(name, { headers: { ...headers, origin: publicOrigin, authorization: person }, body }, below))

test('a page call answers alike through the rstack dev gateway and on the reference page listener', { skip }, async () => {
  const statuses = new Set()
  for (const [name, body] of [
    ['echo-request', '{}'],
    ['assess-permit', json({ activity: 'Night roadworks', site: 'Harbour road' })],
    ['assess-permit', 'not JSON'],
    ['list-records', fullBody],
  ]) {
    const dev = await throughGateway(name, body)
    const ref = await throughSession(name, body)
    // Each page names its own origin, which echo-request reports.
    if (name === 'echo-request') for (const answer of [dev, ref]) answer.body = { ...JSON.parse(answer.body), origin: undefined }
    assert.deepEqual(ref, dev, name + ' ' + body.slice(0, 20))
    statuses.add(dev.status)
  }
  assert.deepEqual([...statuses].sort(), [200, 400])
})

// Every request header reaches the binding, which hides the credentials from the handler, and
// every answer header reaches the browser, the function's own cookie included.
test('a page function sees the same headers on both hosts, and the browser gets its every answer header', { skip }, async () => {
  const dev = await throughGateway('echo-request', '{}')
  const ref = await throughSession('echo-request', '{}')
  const { accept, 'content-type': type, 'if-match': match, 'idempotency-key': key, 'sec-fetch-site': site,
    'x-forwarded-for': forwarded, 'x-page': custom } = pageHeaders
  const shown = { accept, 'content-type': type, 'if-match': match, 'idempotency-key': key, 'sec-fetch-site': site,
    'x-forwarded-for': forwarded, 'x-page': custom }
  assert.deepEqual(JSON.parse(dev.body), { ...shown, origin: gateway.origin })
  assert.deepEqual(JSON.parse(ref.body), { ...shown, origin: publicOrigin })
  for (const answer of [dev, ref]) {
    assert.deepEqual(answer.headers, {
      'cache-control': 'public, max-age=60', 'content-type': 'application/json', etag: '"2"', 'retry-after': '5',
      'registry-call-id': '<call id>', 'set-cookie': 'session=function',
      traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01', 'x-content-type-options': 'nosniff',
      'x-function': 'internal',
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
  const ref = await refPage('echo-request', { body: '{}' })
  assert.deepEqual([ref.status, dev.status], [200, 200])
  const [refBody, devBody] = [await ref.json(), JSON.parse(dev.body)]
  delete devBody.origin
  assert.deepEqual(refBody, devBody)
  // Each side's HTTP client fills Accept and gives the body no content type.
  assert.deepEqual(refBody, { accept: '*/*' })
})

// Every request header reaches the binding, so a page function gets the headers its caller's
// HTTP client added on both hosts: here Node's fetch, on the way to either host.
test('a page function gets its caller\'s HTTP client headers on both hosts', { skip }, async () => {
  const dev = await throughGateway('transport-headers', '{}')
  const ref = await throughSession('transport-headers', '{}')
  assert.deepEqual(transportHeaders, ['accept-encoding', 'accept-language', 'sec-fetch-mode', 'user-agent'])
  for (const answer of [dev, ref]) {
    assert.deepEqual(JSON.parse(answer.body),
      { 'accept-encoding': 'gzip, deflate', 'accept-language': '*', 'sec-fetch-mode': 'cors', 'user-agent': 'node' })
  }
})

// Both hosts pass a function's redirect on as it gave it, its Location and body included, and
// an empty answer too.
test('a page function redirect or empty answer answers alike', { skip }, async () => {
  const answered = []
  for (const status of [204, 205, 300, 301, 302, 303, 304, 307, 308]) {
    const body = json({ status })
    const browser = await throughGateway('redirect-answer', body)
    const ref = await throughSession('redirect-answer', body)
    assert.deepEqual(ref, browser, String(status))
    answered.push([ref.status, ref.headers.location, ref.headers['registry-call-id'], ref.body])
  }
  const redirect = status => [status, '/elsewhere', '<call id>', 'moved']
  assert.deepEqual(answered, [
    [204, '/elsewhere', '<call id>', ''], [205, '/elsewhere', '<call id>', ''], redirect(300), redirect(301), redirect(302),
    redirect(303), [304, '/elsewhere', '<call id>', ''], redirect(307), redirect(308),
  ])
})

test('any method reaches a page function on both hosts', { skip }, async () => {
  for (const method of ['GET', 'PUT', 'DELETE']) {
    const dev = await seen(devPage('assess-permit', { method }))
    const ref = await seen(refPage('assess-permit', { method }))
    assert.deepEqual(ref, dev, method)
    assert.deepEqual([ref.status, JSON.parse(ref.body)], [405, { message: 'Send a POST request.' }])
  }
})

test('each host loads a function as its own file in the bundle', { skip }, async () => {
  const [dev, ref] = await both('page', 'module-file', '{}')
  assert.deepEqual(ref.body, dev.body)
  assert.deepEqual(JSON.parse(ref.body), { protocol: 'file:', file: 'functions/module-file.mjs' })
})

// The rstack dev gateway reads at most 4 MiB of a function's answer.
const answerLimit = 4 * 1024 * 1024
// A whole answer at the limit stays out of a failure message: its length stands in.
const sized = answer => ({ ...answer, body: answer.body.length > 1024 ? answer.body.length : answer.body })

test('a page function answer of 4 MiB answers alike', { skip }, async () => {
  const body = json({ size: answerLimit })
  const dev = await throughGateway('sized-answer', body)
  const ref = await throughSession('sized-answer', body)
  assert.deepEqual(sized(ref), sized(dev))
  assert.equal(ref.status, 200)
})

// Past 4 MiB once decoded, or in a content coding that does not decode, an answer is the
// function's failure on both hosts: 500 with the function problem and the call's ID.
test('a page function answer past 4 MiB or that does not decode answers alike', { skip }, async t => {
  t.mock.method(console, 'error', () => {})
  t.mock.method(console, 'log', () => {})
  for (const [name, call, code] of [
    ['sized-answer', { size: answerLimit + 1 }, 'function.answer-too-large'],
    ['encoded-answer', { size: answerLimit + 1, codings: 'gzip' }, 'function.answer-too-large'],
    ['encoded-answer', { size: 64, codings: 'gzip', corrupt: true }, 'function.failed'],
  ]) {
    const body = json(call)
    const dev = await throughGateway(name, body)
    const ref = await throughSession(name, body)
    assert.deepEqual(ref, dev, body)
    const problem = JSON.parse(ref.body)
    assert.deepEqual([ref.status, problem.code, problem.traceId], [500, code, '<call id>'], body)
  }
})

// The rstack dev gateway's HTTP client decodes the content codings it supports before the
// 4 MiB limit applies, and passes an answer naming any other coding as it is. The reference
// host decodes the same codings.
test('a page function answer with content codings answers alike', { skip }, async () => {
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
    { size: answerLimit, codings: 'gzip' },
  ]) {
    const body = json(call)
    const dev = await throughGateway('encoded-answer', body)
    const ref = await throughSession('encoded-answer', body)
    assert.deepEqual(sized(ref), sized(dev), body)
    answered.push(ref.status)
  }
  assert.deepEqual(answered, Array(9).fill(200))
})

// Both Coordinator listeners serve a function path with a query, as they serve one without.
test('a query, a bare ? included, reaches a function alike on both hosts', { skip }, async () => {
  const bearer = 'Bearer ' + hostKey
  for (const query of ['?', '?attempt=1']) {
    const ref = await seen(coordinator(reference.coordinatorOrigin, '/api/functions/digest-application' + query, json(application), bearer))
    assert.deepEqual(ref, await seen(coordinator(development.origin, '/functions/digest-application' + query, json(application), bearer)))
    assert.equal(ref.status, 200, query)
  }
  const body = json({ activity: 'Night roadworks', site: 'Harbour road' })
  const dev = await throughGateway('assess-permit', body, pageHeaders, '/api/functions/assess-permit?')
  const ref = await throughSession('assess-permit', body, pageHeaders, '?')
  assert.deepEqual(ref, dev)
  assert.equal(ref.status, 200)
})

test('a page call reaches BReg through the functions door with its pass on both hosts, and never with the page\'s bearer', { skip }, async () => {
  const init = { headers: { 'content-type': 'application/json', authorization: person }, body: '{}' }
  const dev = await seen(devPage('list-records', init))
  const ref = await seen(refPage('list-records', init))
  const expected = [['GET', '/v1/records/licences', 'licence-officer', credential]]
  assert.deepEqual(dev.breg, expected)
  assert.deepEqual(ref.breg, expected)
  assert.deepEqual([session.refusals, devSession.refusals], [[], []])
})

test('the private page listeners differ on Coordinator-only functions', { skip }, async () => {
  // Session owns page admission on the reference host. In preview the host
  // also checks whether the function is Coordinator-only.
  const coordinatorOnly = await both('page', 'digest-application', json(application))
  assert.deepEqual(coordinatorOnly.map(answer => answer.status), [404, 200])
})

test('the private Coordinator listeners differ on page-only functions', { skip }, async () => {
  // The reference listener relies on its temporary key. Preview also checks
  // whether the function admits a Coordinator call.
  const pageOnly = await both('coordinator', 'assess-permit', json({ activity: 'Road closure', site: 'Harbour road' }))
  assert.deepEqual(pageOnly.map(answer => answer.status), [404, 200])
})

test('the private page listeners differ on calls without platform headers', { skip }, async t => {
  const logged = t.mock.method(console, 'log', () => {})
  const unsigned = await Promise.all([development.origin + '/functions/', reference.functionsOrigin + '/api/functions/']
    .map(prefix => seen(fetch(prefix + 'assess-permit', { method: 'POST', body: '{}' }))))
  assert.deepEqual(unsigned.map(answer => answer.status), [401, 500])
  assert.equal(JSON.parse(unsigned[1].body).code, 'function.failed')
  assert.deepEqual(logged.mock.calls.map(call => JSON.parse(call.arguments[0])), [{
    level: 'error', function: 'assess-permit', message: "The call came without the platform's call headers, so the function did not run.",
  }])
})

test('only the preview exposes the function failure detail and stack', { skip }, async t => {
  const errors = t.mock.method(console, 'error', () => {})
  const logged = t.mock.method(console, 'log', () => {})
  const [devFailed, refFailed] = await both('page', 'fail-always', '{}')
  assert.deepEqual([devFailed.status, refFailed.status], [500, 500])
  const [devProblem, refProblem] = [JSON.parse(devFailed.body), JSON.parse(refFailed.body)]
  assert.deepEqual([devProblem.code, devProblem.detail, devProblem.traceId, typeof devProblem.stack],
    ['function.failed', 'synthetic failure', '<call id>', 'string'])
  assert.deepEqual([refProblem.code, refProblem.detail, refProblem.traceId, refProblem.stack],
    ['function.failed', 'The function failed.', '<call id>', undefined])
  const [error] = errors.mock.calls
  assert.equal(errors.mock.calls.length, 1)
  assert.match(error.arguments[0], /^Function fail-always call [0-9a-f]{32} \[error\]: The function failed: synthetic failure$/u)
  const [entry] = logged.mock.calls
  const { callId, ...line } = JSON.parse(entry.arguments[0])
  assert.equal(logged.mock.calls.length, 1)
  assert.match(callId, callIdShape)
  assert.deepEqual(line, { level: 'error', function: 'fail-always', message: 'The function failed: synthetic failure' })
})

test('the reference host caps encoded bytes before decoding a function answer', { skip }, async () => {
  // The reference host collects the encoded stream before decoding. The
  // preview gateway reads a stream that its HTTP client has already decoded.
  const body = json({ size: answerLimit - 64, codings: 'gzip', random: true })
  const dev = await throughGateway('encoded-answer', body)
  const ref = await throughSession('encoded-answer', body)
  assert.equal(dev.status, 200)
  assert.equal(ref.status, 500)
  assert.equal(JSON.parse(ref.body).code, 'function.answer-too-large')
})

test('a request past its manifest body limit answers alike on both hosts', { skip }, async () => {
  // One extra UTF-8 byte beyond list-records' 32 KiB, including the JSON framing.
  const oversize = fullBody.replace('x', 'é')
  const rejected = {
    status: 413,
    body: json({
      type: 'https://id.registrystack.org/problems/registry-platform/function/body-too-large',
      title: 'Function body too large',
      status: 413,
      code: 'function.body-too-large',
      detail: 'The request body exceeds the function limit.',
      traceId: '<call id>',
      outcomeUnknown: false,
    }),
    headers: {
      'content-type': 'application/problem+json',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'registry-call-id': '<call id>',
    },
    breg: [],
  }
  assert.deepEqual(await throughGateway('list-records', oversize), rejected)
  assert.deepEqual(await throughSession('list-records', oversize), rejected)
  const direct = { ...rejected, headers: { ...rejected.headers, 'cache-control': 'private, no-store' } }
  assert.deepEqual(await both('coordinator', 'list-records', oversize), [direct, direct])
})

test('a declared answer length over the function limit answers alike on both hosts', { skip }, async () => {
  const body = json({ size: 1_048_577, declareLength: true })
  const dev = await throughGateway('sized-answer', body)
  const ref = await throughSession('sized-answer', body)
  assert.deepEqual(sized(ref), sized(dev))
  assert.deepEqual([ref.status, JSON.parse(ref.body).code, JSON.parse(ref.body).detail], [
    500, 'function.answer-too-large', 'The declared answer length exceeds the function limit.',
  ])
})

test('a page function answer cut at the call deadline answers alike', { skip }, async t => {
  const errors = t.mock.method(console, 'error', () => {})
  const logged = t.mock.method(console, 'log', () => {})
  const cut = []
  for (const through of [throughGateway, throughSession]) {
    try {
      cut.push(await through('endless-answer', '{}'))
    } finally {
      globalThis.referenceEndAnswer?.()
    }
  }
  const deadlineAnswer = {
    status: 504,
    body: JSON.stringify({
      type: 'https://id.registrystack.org/problems/registry-platform/function/timeout',
      title: 'Function timed out',
      status: 504,
      code: 'function.timeout',
      detail: 'The function did not answer in time.',
      traceId: '<call id>',
      outcomeUnknown: true,
    }),
    headers: {
      'content-type': 'application/problem+json',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'registry-call-id': '<call id>',
    },
    breg: [],
  }
  assert.deepEqual(cut, [deadlineAnswer, deadlineAnswer])

  const withoutId = line => line.replace(/ call [0-9a-f]{32} /u, ' call <call id> ')
  assert.deepEqual(errors.mock.calls.map(call => call.arguments.map(withoutId)), [
    ['Function endless-answer call <call id> [error]: The function\'s answer did not end by the call\'s deadline.'],
    ['Function endless-answer call <call id> did not answer in time.'],
  ])
  const [entry] = logged.mock.calls
  const { callId, ...line } = JSON.parse(entry.arguments[0])
  assert.match(callId, callIdShape)
  assert.deepEqual(line, {
    level: 'error', function: 'endless-answer', message: 'The function\'s answer did not end by the call\'s deadline.',
  })
  assert.equal(logged.mock.calls.length, 1)
})
