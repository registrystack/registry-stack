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
import { createHash } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { once } from 'node:events'
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import pg from 'pg'
import problemMarkers from '../../../../crates/registry-session/tests/fixtures/function-problem-markers.json' with { type: 'json' }
import { bundleDigest, startHost } from '../host.mjs'
import { assertRawBytesEqual, rawHttpRequest } from './raw-http.mjs'
import {
  clientPackage, deadlineFunctions, defaultBodyBytes, deterministicEncodedPayload, manifestTimeoutsMs, permitReviewBundle,
  probeHeaders, startSession, stubBreg, transportHeaders, webhookCaller,
} from './service-bundle.mjs'
import {
  definitionDigest, mebibyte, startServiceSession, statisticsBreg, statisticsBundle, statisticsFunctions, statisticsMachine,
} from './statistics-bundle.mjs'
import { assertClockAnswer, assertCut, assertLargeDownload, assertNextBytes, assertSseAnswer } from './stream-answers.mjs'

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
// When the stand-in for Session's webhook check received each delivery.
const receivedAt = '2026-12-18T09:00:00.000Z'

// Each case names a function and sends a page request body.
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
]

let scratch
let breg
let session
let devSession
let reference
let development
let gateway
let webhookHost
let webhookGateway

// One line of a function's log, as rstack dev's run.mjs shows it.
const functionLogLine = ({ level, function: name, callId, message }) =>
  ('Function ' + name + ' call ' + (callId ?? 'without an ID') + ' [' + level + ']: ' + message)
    .replace(/rsp1_[A-Za-z0-9_-]*/gu, 'rsp1_[removed]')

before(async () => {
  if (skip) return
  scratch = await mkdtemp(join(tmpdir(), 'reference-parity-'))
  const { bundle, manifest } = await permitReviewBundle(scratch)
  assert.equal(manifest.functions.find(item => item.id === 'disconnect-stream')?.stream?.productCalls, false)
  breg = await stubBreg()
  session = await startSession({ manifest, breg: breg.origin, credential, person: signedIn })
  reference = await startHost(bundle, await bundleDigest(bundle), {
    functionsPort: 0, pagesPort: 0, publicOrigin,
    productsUrl: session.productsUrl, report: () => {},
  })

  // The rstack dev side, prepared as clients/typescript/preview/run.mjs prepares it, from its
  // own copy of the bundle, so neither host shares the other's modules. Its gateway and its
  // functions door share one set of live passes.
  const devBundle = join(scratch, 'development-bundle')
  await cp(bundle, devBundle, { recursive: true })
  const devBundleDigest = await bundleDigest(devBundle)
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
  for (const { id: name, timeoutSeconds, bodyBytes, stream } of manifest.functions) {
    const limits = { timeoutSeconds, bodyBytes }
    if (stream !== undefined) limits.stream = Object.freeze({ ...stream })
    const hostCall = Object.freeze({
      productsUrl: devSession.productsUrl, secrets: Object.freeze({}), bundleDigest: devBundleDigest,
      declarationDigest: manifest.declarationDigest, serviceId: manifest.serviceId,
      limits: Object.freeze(limits),
      log: line => console.error(functionLogLine(line)), dev: Object.freeze({ showErrors: true }),
    })
    const { default: module } = await import(pathToFileURL(join(devBundle, 'functions', name + '.mjs')).href)
    handlers.set(name, {
      async handle(request) {
        // The gateway already started its deadline when it forwarded the request.
        // Make dispatch take longer than timer rounding so the binding needs the gateway margin.
        if (deadlineFunctions.includes(name)) await delay(50)
        return module.handle(request, hostCall)
      },
      notStarted: module.notStarted,
    })
  }
  const timeouts = manifestTimeoutsMs(manifest)
  development = await startFunctionHost(handlers, {
    authorize: functionHostAuthorizer(hostKey),
    coordinatorOnly: previewPolicy(manifest.preview).coordinatorFunctions,
    machineFunctions: new Set(machineFunctions(manifest)),
    functionLimits,
    functionTimeouts: timeouts,
  })
  // The gateway takes each page call's pass and call headers from Session's check, here the
  // stand-in's, which mints the pass the functions door works on.
  gateway = await startPreviewGateway({
    port: 0, productId: manifest.product.id, breg: breg.origin, application: development.origin, functionKey: hostKey,
    publicDirectory: join(devBundle, manifest.staticOutput), preview: manifest.preview,
    declarationDigest: manifest.declarationDigest, passes, functionLimits, functionTimeouts: timeouts,
    session: devSession.gatewaySession(),
  })
  assert.deepEqual(JSON.parse(await readFile(join(bundle, 'manifest.json'), 'utf8')).preview.coordinatorFunctions, ['digest-application'])

  // A delivery reaches the rstack dev function host only through its gateway's webhook route,
  // after Session's webhook check, and the host serves webhook functions from a generation, as
  // run.mjs serves every function. So the webhook cases run through a second gateway, in front
  // of a stand-in for that check, to a host that serves the same handlers as one generation.
  const { createSessionGateway } = await import(new URL('session-gateway.mjs', preview).href)
  const webhookCheck = await devSession.startWebhookCheck({ receivedAt })
  const generation = {
    id: 1, handlers, policy: previewPolicy(manifest.preview), declarationDigest: manifest.declarationDigest,
    functionLimits, functionTimeouts: timeouts, functionProducts: functionProducts(manifest), functionServiceProducts: {},
    machineFunctions: new Set(machineFunctions(manifest)),
  }
  const generations = { current: () => generation, get: id => id === 1 ? generation : undefined, hold: () => () => {}, warn() {} }
  webhookHost = await startFunctionHost(undefined, {
    authorize: functionHostAuthorizer(hostKey), coordinatorOnly: previewPolicy(manifest.preview).coordinatorFunctions,
    machineFunctions: new Set(machineFunctions(manifest)), generations,
  })
  webhookGateway = await startPreviewGateway({
    origin: null, port: 0, productId: manifest.product.id, breg: breg.origin, application: webhookHost.origin,
    functionKey: hostKey, publicDirectory: join(devBundle, manifest.staticOutput), preview: manifest.preview,
    declarationDigest: manifest.declarationDigest, passes, functionLimits,
    functionTimeouts: timeouts, generations,
    session: createSessionGateway({
      publicOrigin: webhookCheck, checkOrigin: webhookCheck, passCheckOrigin: webhookCheck, webhookCheckOrigin: webhookCheck,
      timeoutMilliseconds: 2_000,
    }),
  })
})


after(async () => {
  await closeStatistics()
  await webhookGateway?.close()
  await webhookHost?.close()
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
// Raw calls also check that the function's declared length reaches the caller.
const significantRaw = response => Object.fromEntries(Object.entries(response.headers)
  .filter(([name]) => name === 'content-length' || !transport.has(name))
  .map(([name, value]) => [name, name === 'registry-call-id' ? sameCallId(String(value)) : value]))
const withoutCallIds = text => text.replace(/"traceId":"[0-9a-f]{32}"/gu, '"traceId":"<call id>"')

// Internal platform and preview headers that must never reach a browser.
const internalBrowserHeaders = [
  'registry-call-pass', 'registry-call-timeout', 'registry-call-caller', 'registry-call-preview-not-started',
  'registry-session-answer', 'registry-function-product-refused',
  'x-registry-preview-function', 'x-registry-preview-origin',
]

function assertNoInternalMarkers(headers, label) {
  for (const name of internalBrowserHeaders) {
    assert.equal(headers[name], undefined, `${label}: internal header ${name} exposed`)
  }
}

function assertHeaderParity(refHeaders, devHeaders, label) {
  const refKeys = Object.keys(refHeaders).sort()
  const devKeys = Object.keys(devHeaders).sort()
  assert.deepEqual(refKeys, devKeys, `${label}: response header names differ`)
  for (const key of refKeys) {
    assert.equal(refHeaders[key] === devHeaders[key], true, `${label}: response header ${key} differs`)
  }
}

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
// One host at a time, so each answer's BReg calls are its own.
async function both(_caller, name, body) {
  const init = { headers: { 'content-type': 'application/json' }, body }
  return [await seen(devPage(name, init)), await seen(refPage(name, init))]
}

test('each call answers alike on the rstack dev function host and the reference host', { skip }, async () => {
  const statuses = new Set()
  for (const [caller, name, body] of cases) {
    const label = [caller, name, body.slice(0, 40)].join(' ')
    const [dev, ref] = await both(caller, name, body)
    assert.deepEqual(ref, dev, label)
    statuses.add(dev.status)
  }
  // The cases reach every answer class both hosts give alike.
  assert.deepEqual([...statuses].sort(), [200, 400, 404])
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

// The handler reads the page's own cookie without Session's credentials, and the browser
// receives the function's own response cookie.
test('a page function sees the same headers on both hosts, and the browser gets its every answer header', { skip }, async () => {
  const headers = {
    ...pageHeaders,
    cookie: '__hOST-Registry-Session=fixture; session=browser; Registry-Signin=fixture',
  }
  const dev = await throughGateway('echo-request', '{}', headers)
  const ref = await throughSession('echo-request', '{}', headers)
  const { accept, 'content-type': type, 'if-match': match, 'idempotency-key': key, 'sec-fetch-site': site,
    'x-forwarded-for': forwarded, 'x-page': custom } = pageHeaders
  const shown = { accept, 'content-type': type, cookie: pageHeaders.cookie,
    'if-match': match, 'idempotency-key': key, 'sec-fetch-site': site,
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

// One POST over plain HTTP returning raw wire bytes and headers, so neither request
// Accept-Encoding nor response Content-Encoding is altered by fetch.
const rawHttpPost = (url, headers, body) => rawHttpRequest(url, { method: 'POST', headers, body: body ?? '' })

// One POST over plain HTTP, so the request carries only the headers named here: fetch adds an
// Accept of its own.
async function rawPost(url, headers, body) {
  const response = await rawHttpPost(url, headers, body)
  return { status: response.status, body: response.body.toString() }
}

async function throughGatewayRaw(name, body, headers = pageHeaders, path = '/api/functions/' + name) {
  const response = await rawHttpPost(gateway.origin + path, { ...headers, origin: gateway.origin }, body)
  return { status: response.status, body: response.body, headers: significantRaw(response) }
}

async function throughSessionRaw(name, body, headers = pageHeaders, below = '') {
  const response = await session.rawCall(reference.functionsOrigin + '/api/functions/' + name + below, name,
    { headers: { ...headers, origin: publicOrigin, authorization: person }, body })
  return { status: response.status, body: response.body, headers: significantRaw(response) }
}

test('a page call without Accept or a content type reaches the function alike', { skip }, async () => {
  const dev = await rawPost(gateway.origin + '/api/functions/echo-request',
    { origin: gateway.origin, 'registry-client': 'page' }, '{}')
  const ref = await session.rawCall(reference.functionsOrigin + '/api/functions/echo-request', 'echo-request', { body: '{}' })
  assert.deepEqual([ref.status, dev.status], [200, 200])
  const [refBody, devBody] = [JSON.parse(ref.body.toString('utf8')), JSON.parse(dev.body)]
  delete devBody.origin
  assert.deepEqual(refBody, devBody)
  // Neither host injects Accept or a content type when the caller omits them.
  assert.deepEqual(refBody, {})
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

// Both hosts forward the caller's Accept-Encoding unchanged, including leaving it absent when the
// caller sent none.
test('each host forwards the caller\'s Accept-Encoding unchanged', { skip }, async t => {
  await t.test('explicit Accept-Encoding values reach the function unchanged on both hosts', async () => {
    for (const acceptEncoding of ['br, gzip;q=0.8', 'identity', 'x-custom']) {
      const headers = { ...pageHeaders, 'accept-encoding': acceptEncoding }
      const label = `accept-encoding ${acceptEncoding}`
      const dev = await throughGatewayRaw('transport-headers', '{}', headers)
      const ref = await throughSessionRaw('transport-headers', '{}', headers)
      assert.equal(dev.status, 200, `dev ${label} status`)
      assert.equal(ref.status, 200, `ref ${label} status`)
      const devSeen = JSON.parse(dev.body.toString('utf8'))
      const refSeen = JSON.parse(ref.body.toString('utf8'))
      assert.equal(devSeen['accept-encoding'], acceptEncoding, `dev ${label}`)
      assert.equal(refSeen['accept-encoding'], acceptEncoding, `ref ${label}`)
      assert.deepEqual(refSeen, devSeen, label)
    }
  })

  await t.test('omitted Accept-Encoding is not injected by either host', async () => {
    const dev = await throughGatewayRaw('transport-headers', '{}', pageHeaders)
    const ref = await throughSessionRaw('transport-headers', '{}', pageHeaders)
    assert.equal(dev.status, 200, 'dev omitted accept-encoding status')
    assert.equal(ref.status, 200, 'ref omitted accept-encoding status')
    const devSeen = JSON.parse(dev.body.toString('utf8'))
    const refSeen = JSON.parse(ref.body.toString('utf8'))
    assert.equal(refSeen['accept-encoding'], undefined, 'ref omitted accept-encoding')
    assert.equal(devSeen['accept-encoding'], undefined, 'dev omitted accept-encoding')
    assert.deepEqual(refSeen, devSeen, 'omitted accept-encoding')
  })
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

const fourMiB = 4 * 1024 * 1024

// Success answers have no size limit, even when the function declares their length.
for (const [label, call] of [
  ['a page function answer of 4 MiB arrives whole', { size: fourMiB }],
  ['a page function answer above 4 MiB arrives whole', { size: fourMiB + 1 }],
  ['a declared answer length above bodyBytes arrives intact', { size: defaultBodyBytes + 1, declareLength: true }],
]) {
  test(label, { skip }, async t => {
    const expected = Buffer.alloc(call.size, 'x')
    const dev = await throughGatewayRaw('sized-answer', json(call))
    const ref = await throughSessionRaw('sized-answer', json(call))
    for (const [hostName, answer] of [['dev', dev], ['ref', ref]]) {
      await t.test(hostName, () => {
        assert.equal(answer.status, 200)
        assert.equal(answer.headers['content-type'], 'text/plain')
        assert.equal(answer.headers['content-encoding'], undefined)
        assert.equal(answer.headers[problemMarkers.header], undefined)
        assert.equal(answer.headers['registry-call-id'], '<call id>')
        assertNoInternalMarkers(answer.headers, hostName)
        if (call.declareLength) assert.equal(answer.headers['content-length'], String(call.size))
        assertRawBytesEqual(answer.body, expected, hostName)
      })
    }
    assertHeaderParity(ref.headers, dev.headers, label)
  })
}

// Raw gzip bytes near 4 MiB pass unchanged through each host with content-encoding
// intact. On a 200 answer the binding strips any authored or caller-sent registry-function-outcome
// header so no internal marker is exposed to a browser; on a binding-marked status >= 400 encoded
// answer, registry-function-outcome: unknown stays intact alongside content-encoding.
test('a gzip answer near 4 MiB passes unchanged with content-encoding and outcome header boundaries intact', { skip }, async t => {
  await t.test('200 gzip near 4 MiB passes raw bytes and strips authored or inbound outcome headers', async () => {
    const nearCall = { size: fourMiB - 2048, codings: 'gzip', seed: 0x3030_0002, authorOutcome: 'unknown' }
    const nearExpected = await deterministicEncodedPayload(nearCall)
    assert.ok(nearExpected.length > fourMiB - 4096 && nearExpected.length <= fourMiB,
      'expected wire payload near 4 MiB')
    const spoofedHeaders = { ...pageHeaders, 'accept-encoding': 'gzip', [problemMarkers.header]: 'unknown' }
    const nearDev = await throughGatewayRaw('encoded-answer', json(nearCall), spoofedHeaders)
    const nearRef = await throughSessionRaw('encoded-answer', json(nearCall), spoofedHeaders)
    for (const [hostName, answer] of [['dev', nearDev], ['ref', nearRef]]) {
      assert.equal(answer.status, 200, `${hostName} near-4MiB status`)
      assert.equal(answer.headers['content-type'], 'text/plain', `${hostName} near-4MiB content-type`)
      assert.equal(answer.headers[problemMarkers.header], undefined, `${hostName} near-4MiB outcome header absent on 200`)
      assertNoInternalMarkers(answer.headers, `${hostName} near-4MiB`)
      assert.equal(answer.headers['content-encoding'], 'gzip', `${hostName} near-4MiB content-encoding`)
      assertRawBytesEqual(answer.body, nearExpected, `${hostName} near-4MiB`)
    }
    assert.equal(Buffer.compare(nearDev.body, nearRef.body), 0, 'near-4MiB dev/ref raw bytes differ')
    assertHeaderParity(nearRef.headers, nearDev.headers, 'near-4MiB')
  })

  for (const [label, call, contentType] of [
    ['binding-marked 409 gzip', { size: 65_536, codings: 'gzip', seed: 0x3030_0003, status: 409, unknownOutcome: true }, 'text/plain'],
    ['binding-marked 500 problem gzip', {
      size: 64, codings: 'gzip', seed: 0x3030_0004, status: 500, unknownOutcome: true, contentType: 'application/problem+json',
    }, 'application/problem+json'],
  ]) {
    await t.test(`${label} keeps content-encoding and binding-emitted outcome header intact`, async () => {
      const expected = await deterministicEncodedPayload(call)
      const dev = await throughGatewayRaw('encoded-answer', json(call), { ...pageHeaders, 'accept-encoding': 'gzip' })
      const ref = await throughSessionRaw('encoded-answer', json(call), { ...pageHeaders, 'accept-encoding': 'gzip' })
      for (const [hostName, answer] of [['dev', dev], ['ref', ref]]) {
        assert.equal(answer.status, call.status, `${hostName} ${label} status`)
        assert.equal(answer.headers['content-type'], contentType, `${hostName} ${label} content-type`)
        assert.equal(answer.headers[problemMarkers.header], 'unknown', `${hostName} ${label} outcome header`)
        assertNoInternalMarkers(answer.headers, `${hostName} ${label}`)
        assert.equal(answer.headers['content-encoding'], 'gzip', `${hostName} ${label} content-encoding`)
        assertRawBytesEqual(answer.body, expected, `${hostName} ${label}`)
      }
      assert.equal(Buffer.compare(dev.body, ref.body), 0, `${label} dev/ref raw bytes differ`)
      assertHeaderParity(ref.headers, dev.headers, label)
    })
  }
})

// Both hosts pass encoded answers through without decoding or re-encoding, keeping
// content-encoding intact for known, stacked, corrupt and unknown codings alike.
test('a page function answer with content codings or unknown codings passes unchanged', { skip }, async t => {
  const groups = [
    ['known and stacked codings', [
      { size: 64, codings: 'gzip', seed: 0x3030_0101 },
      { size: 64, codings: 'x-gzip', seed: 0x3030_0102 },
      { size: 64, codings: 'deflate', seed: 0x3030_0103 },
      { size: 64, codings: 'deflate', raw: true, seed: 0x3030_0104 },
      { size: 64, codings: 'gzip, deflate', seed: 0x3030_0105 },
      { size: 64, codings: 'GZIP', seed: 0x3030_0106 },
      { size: fourMiB, codings: 'gzip' },
    ]],
    ['unknown codings', [
      { size: 64, codings: 'compress', seed: 0x3030_0107 },
      { size: 64, codings: 'gzip, compress', seed: 0x3030_0108 },
      { size: 64, codings: 'x-custom-coding', seed: 0x3030_0109 },
    ]],
    ['corrupt gzip bytes pass without decoding', [
      { size: 64, codings: 'gzip', corrupt: true },
    ]],
  ]
  for (const [groupName, encodingCases] of groups) {
    await t.test(groupName, async () => {
      const answered = []
      for (const call of encodingCases) {
        const label = `${call.codings}${call.raw ? ' raw' : ''}${call.corrupt ? ' corrupt' : ''} size=${call.size}`
        const expected = await deterministicEncodedPayload(call)
        const body = json(call)
        const dev = await throughGatewayRaw('encoded-answer', body, { ...pageHeaders, 'accept-encoding': 'gzip, deflate' })
        const ref = await throughSessionRaw('encoded-answer', body, { ...pageHeaders, 'accept-encoding': 'gzip, deflate' })
        for (const [hostName, answer] of [['dev', dev], ['ref', ref]]) {
          assert.equal(answer.status, 200, `${hostName} ${label} status`)
          assert.equal(answer.headers['content-type'], 'text/plain', `${hostName} ${label} content-type`)
          assert.equal(answer.headers[problemMarkers.header], undefined, `${hostName} ${label} outcome header`)
          assertNoInternalMarkers(answer.headers, `${hostName} ${label}`)
          assert.equal(answer.headers['content-encoding'], call.codings, `${hostName} ${label} content-encoding`)
          assertRawBytesEqual(answer.body, expected, `${hostName} ${label}`)
        }
        assert.equal(Buffer.compare(dev.body, ref.body), 0, `${label} dev/ref raw bytes differ`)
        assertHeaderParity(ref.headers, dev.headers, label)
        answered.push(ref.status)
      }
      assert.deepEqual(answered, Array(encodingCases.length).fill(200))
    })
  }
})

test('a query, a bare ? included, reaches a function alike on both hosts', { skip }, async () => {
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

test('the private page listeners differ on calls without platform headers', { skip }, async t => {
  const logged = t.mock.method(console, 'error', () => {})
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
  const [devFailed, refFailed] = await both('page', 'fail-always', '{}')
  assert.deepEqual([devFailed.status, refFailed.status], [500, 500])
  const [devProblem, refProblem] = [JSON.parse(devFailed.body), JSON.parse(refFailed.body)]
  assert.deepEqual([devProblem.code, devProblem.detail, devProblem.traceId, typeof devProblem.stack],
    ['function.failed', 'synthetic failure', '<call id>', 'string'])
  assert.deepEqual([refProblem.code, refProblem.detail, refProblem.traceId, refProblem.stack],
    ['function.failed', 'The function failed.', '<call id>', undefined])
  assert.equal(errors.mock.calls.length, 2)
  const [error, entry] = errors.mock.calls
  assert.match(error.arguments[0], /^Function fail-always call [0-9a-f]{32} \[error\]: The function failed: synthetic failure$/u)
  const { callId, ...line } = JSON.parse(entry.arguments[0])
  assert.match(callId, callIdShape)
  assert.deepEqual(line, { level: 'error', function: 'fail-always', message: 'The function failed.' })
})

// Exercise both sides of 4 MiB on the wire, independently of the decoded size.
for (const [label, call, expectedOutcome] of [
  ['gzip above 4 MiB on the wire with a smaller decoded body arrives unchanged', {
    size: fourMiB - 64, codings: 'gzip', seed: 0x3030_0001,
  }, undefined],
  ['gzip 200 below 4 MiB on the wire with a larger decoded body', { size: fourMiB + 1, codings: 'gzip' }, undefined],
  ['gzip 409 below 4 MiB on the wire with a larger decoded body and outcome header', {
    size: fourMiB + 1, codings: 'gzip', status: 409, unknownOutcome: true,
  }, 'unknown'],
]) {
  test(label, { skip }, async t => {
    const expected = await deterministicEncodedPayload(call)
    if (call.size < fourMiB) assert.ok(expected.length > fourMiB, 'expected wire payload above 4 MiB')
    else assert.ok(expected.length < fourMiB, 'expected wire payload below 4 MiB')
    const headers = { ...pageHeaders, 'accept-encoding': 'gzip' }
    const dev = await throughGatewayRaw('encoded-answer', json(call), headers)
    const ref = await throughSessionRaw('encoded-answer', json(call), headers)
    for (const [hostName, answer] of [['dev', dev], ['ref', ref]]) {
      await t.test(hostName, () => {
        assert.equal(answer.status, call.status ?? 200)
        assert.equal(answer.headers['content-type'], 'text/plain')
        assert.equal(answer.headers[problemMarkers.header], expectedOutcome)
        assertNoInternalMarkers(answer.headers, hostName)
        assert.equal(answer.headers['content-encoding'], 'gzip')
        assertRawBytesEqual(answer.body, expected, hostName)
      })
    }
    assert.equal(Buffer.compare(dev.body, ref.body), 0, `${label} dev/ref raw bytes differ`)
    assertHeaderParity(ref.headers, dev.headers, label)
  })
}

test('an encoded error answer above bodyBytes becomes 503 busy with unknown outcome', { skip }, async t => {
  // Only the encoded bytes exceed the error body bound.
  const call = { size: defaultBodyBytes - 64, codings: 'gzip', seed: 0x3030_0005, status: 409 }
  const expected = await deterministicEncodedPayload(call)
  assert.ok(expected.length > defaultBodyBytes && expected.length < fourMiB)
  const warnings = t.mock.method(console, 'error', () => {})
  const headers = { ...pageHeaders, 'accept-encoding': 'gzip' }
  const dev = await throughGatewayRaw('encoded-answer', json(call), headers)
  const ref = await throughSessionRaw('encoded-answer', json(call), headers)
  for (const [hostName, answer] of [['dev', dev], ['ref', ref]]) {
    assert.equal(answer.status, 503, hostName)
    assert.equal(answer.headers['content-type'], 'application/problem+json', hostName)
    assert.equal(answer.headers['content-encoding'], undefined, hostName)
    assert.equal(answer.headers[problemMarkers.header], 'unknown', hostName)
    assertNoInternalMarkers(answer.headers, hostName)
    const problem = JSON.parse(answer.body)
    assert.equal(problem.code, 'function.busy', hostName)
    assert.equal(problem.outcomeUnknown, true, hostName)
  }
  assertHeaderParity(ref.headers, dev.headers, 'oversized error')
  assert.equal(warnings.mock.calls.length, 2)
  const [previewWarning, referenceWarning] = warnings.mock.calls
  const message = "The function's error answer could not be sent with a known outcome. The answer status was changed to 503."
  assert.equal(previewWarning.arguments[0].replace(/[0-9a-f]{32}/u, '<call id>'),
    `Function encoded-answer call <call id> [warn]: ${message}`)
  const { callId, ...line } = JSON.parse(referenceWarning.arguments[0])
  assert.match(callId, callIdShape)
  assert.deepEqual(line, { level: 'warn', function: 'encoded-answer', message })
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
      outcomeUnknown: problemMarkers.cases.uploadRejected.outcomeUnknown,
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
  // Preview rejects the upload at its gateway. The reference host forwards the binding's problem.
  assert.deepEqual(await throughSession('list-records', oversize), {
    ...rejected, headers: { ...rejected.headers, 'cache-control': 'private, no-store' },
  })
})

async function withStreamedAnswer(host, name, timeoutMs, check, requestHeaders = pageHeaders, expectedStatus = 200) {
  const origin = host === 'dev' ? gateway.origin : reference.functionsOrigin
  const headers = host === 'dev'
    ? { ...requestHeaders, origin }
    : Object.fromEntries(session.prepareCall(name, { ...requestHeaders, origin: publicOrigin, authorization: person }))
  const request = httpRequest(origin + '/api/functions/' + name, { method: 'POST', headers, agent: false })
  const closed = new Promise(resolve => request.once('close', resolve))
  let timedOut = false
  const watchdog = setTimeout(() => {
    timedOut = true
    request.destroy()
  }, timeoutMs)
  try {
    const response = once(request, 'response')
    request.end('{}')
    const [answer] = await response
    assert.equal(answer.statusCode, expectedStatus)
    const chunks = answer.iterator()
    try {
      await check(answer, chunks)
      assert.equal(timedOut, false, 'the caller had to stop the request')
    } finally {
      await chunks.return()
    }
  } finally {
    clearTimeout(watchdog)
    request.destroy()
    await closed
  }
}

async function withOpenAnswer(host, check) {
  try {
    await withStreamedAnswer(host, 'endless-answer', 30_000, async (answer, chunks) => {
      await assertNextBytes(chunks, Buffer.from('started'))
      await check(answer, chunks)
    })
  } finally {
    globalThis.referenceEndAnswer?.()
  }
}

// The stand-in ends the pass without retaining the reason. Match acknowledged
// releases by trace ID even if the release arrives before the caller sees headers.
// This also excludes the refused second call in the disconnect test.
function observeRelease(t, door) {
  const finished = channel('http.server.response.finish')
  const releases = new Map()
  function releaseFor(callId) {
    if (!releases.has(callId)) releases.set(callId, Promise.withResolvers())
    return releases.get(callId)
  }
  const observe = ({ request, response }) => {
    if (request.headers.host === door.productsUrl && request.method === 'DELETE'
      && request.url === '/registry-call-pass' && response.statusCode === 204) {
      const callId = request.headers.traceparent?.split('-')[1]
      releaseFor(callId).resolve(request.headers['registry-function-answer-ended'])
    }
  }
  finished.subscribe(observe)
  t.after(() => finished.unsubscribe(observe))
  return callId => releaseFor(callId).promise
}

test('the download check rejects corrupt bytes across a block boundary', async () => {
  const block = await deterministicEncodedPayload({ size: 65_536, seed: 0x3002, codings: 'gzip' })
  const answer = { headers: { 'content-length': String(1024 * block.length), 'content-encoding': 'gzip' }, complete: true }
  const chunks = [block.subarray(0, -1), Buffer.from([block.at(-1), block[0] ^ 1])]
  await assert.rejects(assertLargeDownload(answer, chunks, 'gzip'),
    new RegExp(`download differs in the range starting at byte ${block.length}$`, 'u'))
})

test('the SSE check rejects malformed and delayed events', async () => {
  const answer = { headers: { 'content-type': 'text/event-stream' }, complete: true }
  await assert.rejects(assertSseAnswer(answer, [Buffer.from('data: 1\n\n')]),
    /expected a numbered event with its write time/u)
  const late = Buffer.from(`data: 1 ${Date.now() - 1_000}\n\n`)
  await assert.rejects(assertSseAnswer(answer, [late]), /event 1 arrived after/u)
})

for (const host of ['dev', 'ref']) {
  for (const [label, name, end, message] of [
    ['first_byte_clock_answers_504_function_timeout', 'silent-stream', 'timeout', "The function did not answer by the call's deadline."],
    ['idle_clock_cuts_the_stream', 'idle-stream', 'idle', "The function's answer was idle for too long."],
    ['total_clock_cuts_the_stream', 'total-stream', 'max', "The function's answer did not end by the call's deadline."],
  ]) {
    test(`${label} (${host})`, { skip }, async t => {
      const errors = t.mock.method(console, 'error', () => {})
      const released = observeRelease(t, host === 'dev' ? devSession : session)
      const started = performance.now()
      let callId
      await withStreamedAnswer(host, name, 6_000, async (answer, chunks) => {
        callId = answer.headers['registry-call-id']
        assert.match(callId, callIdShape)
        await assertClockAnswer(answer, chunks, started, end === 'timeout' ? 1_000 : 2_000)
      }, pageHeaders, end === 'timeout' ? 504 : 200)
      assert.equal(await Promise.race([released(callId), delay(30_000, undefined, { ref: false })]), end)

      const entry = { level: 'error', function: name, callId, message }
      const expected = host === 'dev' ? [functionLogLine(entry)] : [entry]
      if (host === 'dev' && end !== 'timeout') expected.push(`Function ${name} call ${callId} could not complete.`)
      const diagnostics = errors.mock.calls.map(({ arguments: args }) => {
        assert.equal(args.length, 1)
        return host === 'dev' ? args[0] : JSON.parse(args[0])
      })
      assert.deepEqual(diagnostics, expected)
    })
  }

  for (const [label, name, productCalls] of [
    ['product_call_after_timeout_without_product_calls_is_refused_call_ended', 'late-product-stream', false],
    ['product_call_late_in_a_stream_with_product_calls_succeeds', 'late-product-stream-opt-in', true],
  ]) {
    test(`${label} (${host})`, { skip }, async t => {
      const errors = t.mock.method(console, 'error', () => {})
      const door = host === 'dev' ? devSession : session
      const released = observeRelease(t, door)
      const before = breg.calls.length
      const requests = channel('http.server.request.start')
      const productTimes = []
      const started = performance.now()
      const observe = ({ request }) => {
        if (request.headers.host === door.productsUrl && request.url.startsWith('/products/')) {
          productTimes.push(performance.now() - started)
        }
      }
      requests.subscribe(observe)
      t.after(() => requests.unsubscribe(observe))
      let callId
      await withStreamedAnswer(host, name, 6_000, async (answer, chunks) => {
        callId = answer.headers['registry-call-id']
        assert.match(callId, callIdShape)
        await assertNextBytes(chunks, Buffer.from('started'))
        assert.ok(performance.now() - started < 1_000)
        await assertNextBytes(chunks, Buffer.from(productCalls ? 'count: 0' : '403 session.call-ended'))
        assert.equal((await chunks.next()).done, true)
        assert.equal(answer.complete, true)
      })
      assert.equal(await Promise.race([released(callId), delay(30_000, undefined, { ref: false })]), 'completed')
      assert.equal(productTimes.length, 1)
      assert.ok(productTimes[0] > 1_000 && productTimes[0] < 5_000)
      if (productCalls) {
        assert.equal(breg.calls.length, before + 1)
        const [method, path, profile, bearer] = breg.calls[before]
        assert.deepEqual([method, path, profile], ['GET', '/v1/records/licences', 'licence-officer'])
        assert.ok(bearer === credential)
        assert.equal(errors.mock.calls.length, 0)
        return
      }
      assert.equal(breg.calls.length, before)
      assert.equal(errors.mock.calls.length, 1)
      const [line] = errors.mock.calls[0].arguments
      const diagnostic = host === 'dev' ? line : functionLogLine(JSON.parse(line))
      assert.ok(diagnostic.startsWith(`Function ${name} call ${callId} [error]: `))
      assert.ok(diagnostic.includes('limits.stream.productCalls'))
    })
  }

  for (const encoding of ['identity', 'gzip']) {
    test(`large_download_arrives_whole_with_its_content_length (${host}, ${encoding})`, { skip }, async t => {
      const released = observeRelease(t, host === 'dev' ? devSession : session)
      let callId
      await withStreamedAnswer(host, 'large-download', 15_000, async (answer, chunks) => {
        callId = answer.headers['registry-call-id']
        assert.match(callId, callIdShape)
        await assertLargeDownload(answer, chunks, encoding)
      }, { ...pageHeaders, 'accept-encoding': encoding })
      assert.equal(await Promise.race([released(callId), delay(30_000, undefined, { ref: false })]), 'completed')
    })
  }

  test(`sse_stream_delivers_each_event_as_it_is_written (${host})`, { skip }, async t => {
    const errors = t.mock.method(console, 'error', () => {})
    const released = observeRelease(t, host === 'dev' ? devSession : session)
    let callId
    await withStreamedAnswer(host, 'sse-answer', 25_000, async (answer, chunks) => {
      callId = answer.headers['registry-call-id']
      assert.match(callId, callIdShape)
      await assertSseAnswer(answer, chunks)
    })
    assert.equal(await Promise.race([released(callId), delay(30_000, undefined, { ref: false })]), 'completed')
    assert.equal(errors.mock.calls.length, 0)
  })

  test(`chunks_reach_the_caller_before_the_answer_ends (${host})`, { skip }, async () => {
    await withOpenAnswer(host, async (answer, chunks) => {
      const next = Buffer.from([0, 255, 128, 1])
      globalThis.referenceWriteAnswer(next)
      await assertNextBytes(chunks, next)
      globalThis.referenceEndAnswer()
      assert.equal((await chunks.next()).done, true)
      assert.equal(answer.complete, true)
    })
  })

  test(`cut_answer_is_not_a_clean_end (${host})`, { skip }, async t => {
    const errors = t.mock.method(console, 'error', () => {})
    await withOpenAnswer(host, async (answer, chunks) => {
      globalThis.referenceEndAnswer(new Error('synthetic answer failure'))
      await assertCut(answer, chunks)
    })
    assert.equal(errors.mock.calls.length, host === 'dev' ? 1 : 0)
    if (host === 'dev') {
      const args = errors.mock.calls[0].arguments
      assert.equal(args.length, 1)
      assert.ok(/^Function endless-answer call [0-9a-f]{32} could not complete\.$/u.test(args[0]))
    }
  })

  test(`caller_disconnect_frees_the_slot_and_aborts_the_signal (${host})`, { skip }, t =>
    checkDisconnect(t, 'disconnect-answer'))

  test(`caller_disconnect_reaches_the_function_within_2_seconds (${host})`, { skip }, t =>
    checkDisconnect(t, 'disconnect-stream'))

  async function checkDisconnect(t, name) {
    const errors = t.mock.method(console, 'error', () => {})
    const send = signal => host === 'dev'
      ? fetch(gateway.origin + '/api/functions/' + name, {
        method: 'POST', headers: { ...pageHeaders, origin: gateway.origin }, body: '{}', signal,
      })
      : refPage(name, { headers: { ...pageHeaders, origin: publicOrigin, authorization: person }, body: '{}', signal })
    const caller = new AbortController()
    const started = Promise.withResolvers()
    const cancelled = Promise.withResolvers()
    globalThis.referenceAnswerStarted = started.resolve
    globalThis.referenceAnswerCancelled = cancelled.resolve
    // Wait for the function's first write even when a host buffers it. The caller
    // must not see a clean end, whether or not its headers have arrived yet.
    const response = send(caller.signal)
    const outcome = response.then(answer => answer.text()).then(() => 'ended', error => error.name)
    try {
      const startLimit = delay(8_000, undefined, { ref: false })
      const signal = await Promise.race([started.promise, startLimit])
      assert.ok(signal, 'the handler did not start')
      let callId, release
      if (name === 'disconnect-stream') {
        const answer = await Promise.race([response, startLimit])
        assert.equal(answer?.status, 200, 'the declared stream must reach the caller')
        callId = answer.headers.get('registry-call-id')
        assert.match(callId, callIdShape)
        const released = observeRelease(t, host === 'dev' ? devSession : session)
        release = released(callId)
      }
      const refused = await send(AbortSignal.timeout(8_000))
      assert.equal(refused.status, 503)
      assert.equal((await refused.json()).code, 'function.not-started')
      assert.equal(signal.aborted, false)
      assert.equal(typeof globalThis.referenceEndAnswer, 'function', 'the stream must still be open')

      // The function's ten-second deadline ends the signal with a TimeoutError, which the check
      // below refuses, so this limit only ends a wait for a disconnect that never arrives.
      const limit = AbortSignal.timeout(7_000)
      const stopped = Promise.race([
        Promise.all([once(signal, 'abort'), cancelled.promise, release]),
        once(limit, 'abort'),
      ])
      caller.abort()
      assert.equal(await outcome, 'AbortError', 'the answer must not end cleanly')
      await stopped
      assert.equal(signal.aborted, true, 'the disconnect must abort ctx.signal')
      assert.notEqual(signal.reason?.name, 'TimeoutError')
      assert.equal(limit.aborted, false, 'the disconnect must cancel the stream and release the call')
      if (release) assert.equal(await release, 'caller-gone')

      const next = await send(limit)
      assert.equal(next.status, 200, 'the same caller must regain the slot')
      globalThis.referenceEndAnswer()
      assert.equal(await next.text(), 'started')
      const lines = errors.mock.calls.map(({ arguments: args }) => {
        assert.equal(args.length, 1)
        return args[0]
      })
      // The reference host can cancel a reader already errored by the binding on disconnect.
      const warning = lines.indexOf('The reference host could not stop a function answer.')
      if (host === 'ref' && warning !== -1) lines.splice(warning, 1)
      const expected = []
      if (name === 'disconnect-stream') {
        const reopened = next.headers.get('registry-call-id')
        assert.match(reopened, callIdShape)
        assert.notEqual(reopened, callId)
        const marker = (id, message) => ({ level: 'info', function: name, callId: id, message })
        expected.push(
          marker(callId, 'stream started'),
          marker(callId, 'stream cancelled'),
          marker(callId, 'signal aborted'),
          marker(reopened, 'stream started'),
          // The binding also aborts the signal when the reopened answer ends normally.
          marker(reopened, 'signal aborted'),
        )
      }
      if (host === 'dev') assert.deepEqual(lines, expected.map(functionLogLine))
      else assert.deepEqual(lines.map(line => JSON.parse(line)), expected)
    } finally {
      caller.abort()
      globalThis.referenceEndAnswer?.()
      delete globalThis.referenceAnswerStarted
      delete globalThis.referenceAnswerCancelled
      await outcome
    }
  }
}

test('both hosts abort a page function answer at the deadline after the first write (undeclared_stream_is_cut_at_timeout_seconds)', { skip }, async t => {
  const errors = t.mock.method(console, 'error', () => {})
  const before = breg.calls.length
  const callIds = {}
  const releases = {}
  for (const host of ['dev', 'ref']) {
    const released = observeRelease(t, host === 'dev' ? devSession : session)
    const started = performance.now()
    await withOpenAnswer(host, async (answer, chunks) => {
      callIds[host] = answer.headers['registry-call-id']
      assert.match(callIds[host], callIdShape)
      assert.deepEqual(significantRaw(answer), {
        'content-type': 'text/plain',
        'cache-control': 'private, no-store',
        'x-content-type-options': 'nosniff',
        'registry-call-id': '<call id>',
      })
      await assertCut(answer, chunks)
      const elapsed = performance.now() - started
      assert.ok(elapsed >= 950 && elapsed < 5_000)
    })
    releases[host] = await Promise.race([released(callIds[host]), delay(30_000, undefined, { ref: false })])
  }
  assert.equal(breg.calls.length, before)
  assertDeadlineLogs(errors, 'endless-answer',
    "The function's answer did not end by the call's deadline.", callIds)
  assert.equal(releases.ref, 'timeout')
  assert.equal(releases.dev, 'timeout')
})

test('both hosts send a complete timeout problem before the first byte', { skip }, async t => {
  const errors = t.mock.method(console, 'error', () => {})
  const deadlineAnswer = {
    status: 504,
    body: JSON.stringify({
      type: 'https://id.registrystack.org/problems/registry-platform/function/timeout',
      title: 'Function timed out',
      status: 504,
      code: 'function.timeout',
      detail: 'The function did not answer in time.',
      traceId: '<call id>',
      outcomeUnknown: false,
    }),
    headers: {
      'content-type': 'application/problem+json',
      'cache-control': 'private, no-store',
      'x-content-type-options': 'nosniff',
      'registry-call-id': '<call id>',
    },
    breg: [],
  }
  // Both bindings know this handler had no side effects, so neither marks the outcome unknown.
  assert.deepEqual(await throughGateway('slow-answer', '{}'), deadlineAnswer)
  assert.deepEqual(await throughSession('slow-answer', '{}'), deadlineAnswer)
  assertDeadlineLogs(errors, 'slow-answer', "The function did not answer by the call's deadline.")
})

function assertDeadlineLogs(errors, name, message, callIds) {
  const withoutId = line => line.replace(/ call [0-9a-f]{32} /u, ' call <call id> ')
  const referenceErrors = errors.mock.calls.filter(call => call.arguments[0].startsWith('{'))
  const previewErrors = errors.mock.calls.filter(call => !referenceErrors.includes(call))
    .map(call => callIds ? call.arguments : call.arguments.map(withoutId))
  const devCall = `Function ${name} call ${callIds?.dev ?? '<call id>'}`
  const expected = [[devCall + ' [error]: ' + message]]
  // Only a cut after the first write also reaches the gateway as a failed relay.
  if (name === 'endless-answer') expected.push([devCall + ' did not answer in time.'])
  assert.deepEqual(previewErrors, expected)
  assert.equal(referenceErrors.length, 1)
  const [entry] = referenceErrors
  const { callId, ...line } = JSON.parse(entry.arguments[0])
  assert.match(callId, callIdShape)
  if (callIds) assert.equal(callId, callIds.ref)
  assert.deepEqual(line, {
    level: 'error', function: name, message,
  })
}

// A provider's delivery, with its Standard Webhooks headers, a header of its own and the
// credentials and key no delivery hands on. Neither stand-in checks the signature:
// crates/registry-session/tests/webhook.rs covers verification.
const delivery = event => ({
  'content-type': 'application/json', 'webhook-id': event, 'webhook-timestamp': '1797584400',
  'webhook-signature': 'v1,c3ludGhldGljLXNpZ25hdHVyZQ', 'x-provider-extra': 'kept',
  authorization: 'Bearer provider.credential', cookie: 'session=provider', 'idempotency-key': 'provider-key',
})
const deliveryBody = '{"amount":"12.50","note":"synthetic"}'

// A delivery as the provider sends it to rstack dev's gateway, and as Session's webhook check
// and Envoy hand it to the reference host: on the function's own path, with the call headers
// the check sets and without the headers it removes.
const toDevWebhook = (name, { method = 'POST', headers = delivery('msg_parity'), body = deliveryBody } = {}) =>
  seen(fetch(webhookGateway.origin + '/api/webhooks/functions/' + name, { method, headers, body, redirect: 'manual' }))
const toReferenceWebhook = (name, { headers = delivery('msg_parity'), body = deliveryBody } = {}) =>
  seen(session.call(reference.functionsOrigin + '/api/functions/' + name, name, {
    headers, body, caller: webhookCaller, webhook: { event: headers['webhook-id'], receivedAt },
  }))

// Both hosts hand the handler the verified caller and delivery context, the exact body and the
// provider's own headers, its Standard Webhooks headers included, and neither hands on the
// provider's credential or cookie. The binding keys the call on the event, so the provider's
// Idempotency-Key reaches the handler as an ordinary header.
test('a webhook delivery reaches its handler with the same caller, context, body and provider headers on both hosts, and a path that differs', { skip }, async () => {
  const dev = await toDevWebhook('webhook-delivery')
  const ref = await toReferenceWebhook('webhook-delivery')
  const { path: devPath, ...devSeen } = JSON.parse(dev.body)
  const { path: refPath, ...refSeen } = JSON.parse(ref.body)
  assert.deepEqual({ ...ref, body: refSeen }, { ...dev, body: devSeen })
  assert.equal(ref.status, 200)
  assert.deepEqual(refSeen, {
    caller: webhookCaller,
    webhook: { eventId: 'msg_parity', receivedAt, delivery: 'inline' },
    body: deliveryBody,
    headers: {
      'content-type': 'application/json', 'idempotency-key': 'provider-key', 'webhook-id': 'msg_parity',
      'webhook-signature': 'v1,c3ludGhldGljLXNpZ25hdHVyZQ', 'webhook-timestamp': '1797584400', 'x-provider-extra': 'kept',
    },
  })
  // The path differs: Envoy's webhook route rewrites the whole path to the function's own, so
  // the reference handler sees /api/functions/NAME. The rstack dev host gives the handler the
  // webhook route the provider called. Neither carries a path token.
  assert.deepEqual([devPath, refPath], ['/api/webhooks/functions/webhook-delivery', '/api/functions/webhook-delivery'])
})

test('a webhook delivery past its deadline answers 503 with Retry-After: 1 alike on both hosts', { skip }, async t => {
  t.mock.method(console, 'error', () => {})
  const dev = await toDevWebhook('webhook-slow', { headers: delivery('msg_slow') })
  const ref = await toReferenceWebhook('webhook-slow', { headers: delivery('msg_slow') })
  assert.deepEqual(ref, dev)
  assert.equal(ref.status, 503)
  assert.equal(ref.headers['retry-after'], '1')
  assert.equal(JSON.parse(ref.body).code, 'function.timeout')
})

// An oversized delivery with another method: two refusals, and each side gives one first.
// rstack dev's gateway, like Session's own webhook check, reads the method before the body and
// answers 405 with Allow: POST. This test proves that side only. The deployed edge buffers the
// whole body for Session's check before the check runs, so Envoy answers 413
// function.body-too-large first: the Session crate's binary test
// pinned_envoy_hands_real_session_each_webhook_delivery_byte_for_byte proves that side against
// a pinned Envoy. Both are refusals before any function runs, so the difference is kept.
test('the rstack dev gateway refuses an oversized delivery with another method as not allowed before it is too large', { skip }, async () => {
  const oversized = 'a'.repeat(1024 * 1024 + 1)
  const put = await toDevWebhook('webhook-delivery', { method: 'PUT', body: oversized })
  assert.equal(put.status, 405)
  assert.equal(put.headers.allow, 'POST')
  // Each refusal alone: an oversized POST is too large, and a small PUT is not allowed.
  const post = await toDevWebhook('webhook-delivery', { body: oversized })
  assert.equal(post.status, 413)
  assert.equal(JSON.parse(post.body).code, 'function.body-too-large')
  const small = await toDevWebhook('webhook-delivery', { method: 'PUT' })
  assert.equal(small.status, 405)
})

// The store each host uses by default: the memory store rstack dev's run keeps for the service,
// and the PostgreSQL store the reference host opens from its mount, here on a disposable database.
const storeUrl = process.env.REGISTRY_STORE_TEST_DATABASE_URL
const storeSkip = skip || (!storeUrl && 'REGISTRY_STORE_TEST_DATABASE_URL names no disposable database')

// The store case needs a bundle that declares the store, which every reference host serving it
// must open, so it builds its own and runs one host of each kind beside the others.
test('a store operation and a conflicting update through a function answer alike on the memory and PostgreSQL stores', { skip: storeSkip }, async t => {
  const { bundle, manifest } = await permitReviewBundle(scratch, { store: true })
  assert.deepEqual(manifest.store, { collections: ['notes'] })
  const stores = await startSession({ manifest, breg: breg.origin, credential, person: signedIn })
  t.after(() => stores.close())

  const mount = join(scratch, 'store-mount')
  const [connectionsDir, secretsDir] = [join(mount, 'connections'), join(mount, 'secrets')]
  await mkdir(connectionsDir, { recursive: true })
  await mkdir(secretsDir, { recursive: true })
  // The mapping names the store's relay. connectStore below reaches the test database instead.
  await writeFile(join(connectionsDir, 'service-store'), json({
    kind: 'postgres', host: 'service-store', port: 15432, database: 'store', serverName: new URL(publicOrigin).hostname,
  }))
  await writeFile(join(secretsDir, 'service-store'), json({ user: 'store', password: 'synthetic-store-password' }), { mode: 0o600 })
  const storeHost = await startHost(bundle, await bundleDigest(bundle), {
    functionsPort: 0, pagesPort: 0, publicOrigin, productsUrl: stores.productsUrl, report: () => {},
    connectionsDir, secretsDir, connectStore: () => new pg.Pool({ connectionString: storeUrl }),
  })
  t.after(() => storeHost.close())

  // rstack dev's run gives each function the run's memory store through its child; here the
  // function's binding gets the same host store in process.
  const preview = pathToFileURL(join(clientPackage, 'preview') + '/')
  const { functionHostAuthorizer, startFunctionHost } = await import(new URL('host.mjs', preview).href)
  const { manifestFunctionLimits } = await import(new URL('config.mjs', preview).href)
  const { memoryStore } = await import(pathToFileURL(join(clientPackage, 'dist', 'functions', 'store.js')).href)
  const devBundle = join(scratch, 'store-development-bundle')
  await cp(bundle, devBundle, { recursive: true })
  const item = manifest.functions.find(entry => entry.id === 'store-notes')
  assert.deepEqual(item.store, ['notes'])
  const hostCall = Object.freeze({
    productsUrl: stores.productsUrl, secrets: Object.freeze({}), bundleDigest: await bundleDigest(devBundle),
    declarationDigest: manifest.declarationDigest, serviceId: manifest.serviceId,
    limits: Object.freeze({ timeoutSeconds: item.timeoutSeconds, bodyBytes: item.bodyBytes }),
    store: memoryStore(), log: () => {}, dev: Object.freeze({ showErrors: true }),
  })
  const { default: module } = await import(pathToFileURL(join(devBundle, 'functions', 'store-notes.mjs')).href)
  const storeDev = await startFunctionHost(new Map([['store-notes', {
    handle: request => module.handle(request, hostCall), notStarted: module.notStarted,
  }]]), {
    authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), machineFunctions: new Set(),
    functionLimits: manifestFunctionLimits(manifest.preview, manifest.functions), functionTimeouts: manifestTimeoutsMs(manifest),
  })
  t.after(() => storeDev.close())

  const init = { headers: { 'content-type': 'application/json' }, body: json({ key: 'note-1' }) }
  const dev = await seen(stores.call(storeDev.origin + '/functions/store-notes', 'store-notes',
    { ...init, headers: { ...init.headers, 'x-registry-preview-function': hostKey } }))
  const ref = await seen(stores.call(storeHost.functionsOrigin + '/api/functions/store-notes', 'store-notes', init))
  // Versions are opaque and each store counts its own, so each answer names them by role: the
  // version a write gave, read back, and the later one that replaced it.
  const byRole = answer => {
    const result = JSON.parse(answer.body)
    const { created, updated } = result
    assert.equal(typeof created, 'string')
    assert.equal(typeof updated, 'string')
    assert.notEqual(updated, created)
    const named = version => version === created ? '<created>' : version === updated ? '<updated>' : version
    return {
      ...answer,
      body: {
        ...result, created: named(created), updated: named(updated),
        read: { ...result.read, version: named(result.read.version) },
        final: { ...result.final, version: named(result.final.version) },
      },
    }
  }
  assert.deepEqual(byRole(ref), byRole(dev))
  assert.equal(ref.status, 200)
  assert.deepEqual(byRole(ref).body, {
    created: '<created>', read: { value: { text: 'first' }, version: '<created>' }, updated: '<updated>',
    conflict: null, conflictingDelete: false, absent: null,
    final: { value: { text: 'second' }, version: '<updated>' },
  })
})

// Machine functions that read BReg statistics as a service role through the generated
// ctx.asService client, on each side's own pass door: rstack dev's gateway with its machine
// route and internal listener, and Session's machine check and pass door, here the stand-in in
// statistics-bundle.mjs. Each side reaches one BReg double under the role's own credential and
// access profile, so the release role reads releases and the exact role reads :exact only.
let statistics
// What the statistics sides started, closed last first even when the setup fails part way.
const opened = []
async function closeStatistics() {
  while (opened.length) await opened.pop().close()
}
async function statisticsSides() {
  statistics ??= (async () => {
    const { bundle, manifest } = await statisticsBundle(scratch)
    const births = await statisticsBreg()
    opened.push(births)
    const deployed = await startServiceSession({ manifest, breg: births.origin })
    opened.push(deployed)
    const reference = await startHost(bundle, await bundleDigest(bundle), {
      functionsPort: 0, pagesPort: 0, publicOrigin, productsUrl: deployed.productsUrl, report: () => {},
    })
    opened.push(reference)
    const preview = pathToFileURL(join(clientPackage, 'preview') + '/')
    const { functionHostAuthorizer, previewMachineHeader, startFunctionHost } = await import(new URL('host.mjs', preview).href)
    const { startPreviewGateway } = await import(new URL('gateway.mjs', preview).href)
    const { createCallPasses, startCallListener } = await import(new URL('call-pass.mjs', preview).href)
    const { manifestFunctionLimits, machineFunctions } = await import(new URL('config.mjs', preview).href)
    const devBundle = join(scratch, 'statistics-development-bundle')
    await cp(bundle, devBundle, { recursive: true })
    const passes = createCallPasses()
    const logs = []
    const internal = await startCallListener({ passes, log: message => logs.push(message) })
    opened.push(internal)
    const handlers = new Map()
    for (const { id: name, timeoutSeconds, bodyBytes } of manifest.functions) {
      const hostCall = Object.freeze({
        productsUrl: new URL(internal.origin).host, secrets: Object.freeze({}), bundleDigest: await bundleDigest(devBundle),
        declarationDigest: manifest.declarationDigest, serviceId: manifest.serviceId,
        limits: Object.freeze({ timeoutSeconds, bodyBytes }), log: () => {}, dev: Object.freeze({ showErrors: true }),
      })
      const { default: module } = await import(pathToFileURL(join(devBundle, 'functions', name + '.mjs')).href)
      handlers.set(name, { handle: request => module.handle(request, hostCall), notStarted: module.notStarted })
    }
    const functionLimits = manifestFunctionLimits(manifest.preview, manifest.functions)
    const host = await startFunctionHost(handlers, {
      authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(manifest.preview.coordinatorFunctions),
      machineFunctions: new Set(machineFunctions(manifest)), functionLimits, functionTimeouts: manifestTimeoutsMs(manifest),
    })
    opened.push(host)
    assert.equal(previewMachineHeader, 'x-registry-preview-machine')
    const machine = statisticsMachine()
    const roleProduct = role => ({ births: {
      origin: births.origin, kind: 'breg', profile: role, audience: manifest.product.audience,
      authorization: () => 'Bearer service.' + role,
    } })
    // The gateway reads its page calls through Session's local check. These functions have none.
    const pageSession = await startSession({ manifest, breg: births.origin, credential, person: signedIn, passes })
    opened.push(pageSession)
    const devGateway = await startPreviewGateway({
      origin: null, port: 0, productId: manifest.product.id, breg: births.origin, application: host.origin, functionKey: hostKey,
      publicDirectory: join(devBundle, manifest.staticOutput), preview: manifest.preview,
      declarationDigest: manifest.declarationDigest, passes, functionLimits, functionTimeouts: manifestTimeoutsMs(manifest),
      machine: machine.config, functionServiceProducts: manifest.functionServiceProducts,
      serviceProducts: Object.fromEntries(Object.values(statisticsFunctions).map(role => [role, roleProduct(role)])),
      log: message => logs.push(message), session: pageSession.gatewaySession(),
    })
    opened.push(devGateway)
    return { births, deployed, reference, devGateway, machine, logs, manifest }
  })()
  return statistics
}

// One statistics read on each side: a machine client's call through rstack dev's gateway, and
// the same call as Session's machine check admits it to the reference host.
async function statisticsRead(sides, name, query) {
  const search = '?' + new URLSearchParams(query)
  const init = { method: 'POST', headers: { 'idempotency-key': 'statistics-' + search } }
  const read = async (sending, label) => {
    const before = sides.births.calls.length
    const response = await sending
    const body = await response.text()
    assert.ok(body.length < 2048, label + ': the function answers a small summary')
    return { status: response.status, body: JSON.parse(body), breg: sides.births.calls.slice(before).map(([, path, profile, credential]) => [path, profile, credential]) }
  }
  const dev = await read(fetch(sides.devGateway.origin + '/api/machine/functions/' + name + search, {
    ...init, headers: { ...init.headers, authorization: sides.machine.authorization },
  }), 'rstack dev ' + name)
  const ref = await read(fetch(sides.reference.functionsOrigin + '/api/functions/' + name + search, {
    ...init, headers: { ...init.headers, ...sides.deployed.machineCall(name, 'statistics-client') },
  }), 'reference ' + name)
  return { dev, ref }
}

// What the function must find in a released or exact document: the release, the definition
// identity, each dimension's codes, each table with its number of cells, and the bytes BReg sent,
// as the full BReg response carries them.
function documentIdentity(bytes) {
  const document = JSON.parse(bytes)
  return {
    status: 200,
    release: document.release ?? null,
    definitionDigest,
    periods: document.periods.map(period => period.code),
    dimensions: [{ field: 'district', codes: ['north', 'south'] }, { field: 'sex', codes: ['f', 'm'] }],
    tables: [{ id: 'district.sex', cells: 4 }, { id: 'district', cells: 2 }, { id: 'sex', cells: 2 }, { id: '_total', cells: 1 }],
    digest: 'sha256:' + createHash('sha256').update(bytes).digest('hex'),
    reprDigest: 'sha-256=:' + createHash('sha256').update(bytes).digest('base64') + ':',
  }
}

const releaseRole = ['release-reader', 'Bearer service.release-reader']
const exactRole = ['exact-reader', 'Bearer service.exact-reader']
const statisticsBase = '/v1/statistics/births'

test('a machine function lists every release header page and reads a pinned final version through its service role', { skip }, async () => {
  const sides = await statisticsSides()
  const pages = await statisticsRead(sides, 'release-summary', { read: 'pages' })
  assert.deepEqual(pages.ref, pages.dev)
  // BReg's order, period then version descending, two headers a page.
  const listed = sides.births.headers.map(header => ({
    period: header.period, version: header.version, status: 'final', definitionDigest,
    contentDigest: header.contentDigest ?? null, withdrawn: header.withdrawal !== undefined,
  }))
  assert.deepEqual(listed.map(({ period, version, withdrawn }) => [period, version, withdrawn]),
    [['2026-Q3', 1, false], ['2026-Q2', 1, false], ['2026-Q1', 2, true], ['2026-Q1', 1, false]])
  assert.equal(listed[2].contentDigest, null)
  assert.deepEqual(pages.dev.body, { more: false, pages: [listed.slice(0, 2), listed.slice(2, 4)] })
  assert.deepEqual(pages.dev.breg, [[statisticsBase + '/releases', ...releaseRole], [statisticsBase + '/releases', ...releaseRole]])

  const pinned = await statisticsRead(sides, 'release-summary', { read: 'version', period: '2026-Q1', version: '1' })
  assert.deepEqual(pinned.ref, pinned.dev)
  const bytes = sides.births.documentFor('2026-Q1', { version: 1 })
  assert.deepEqual(pinned.dev.body, documentIdentity(bytes))
  assert.deepEqual(pinned.dev.body.release, { period: '2026-Q1', version: 1, status: 'final', snapshot: null,
    computedAt: '2026-04-02T09:00:00+00:00', packageDigest: pinned.dev.body.release.packageDigest })
  // The version the listing names is the one the function read: its header's content digest
  // is the digest of the document's bytes.
  assert.equal(pinned.dev.body.digest, listed[3].contentDigest)
  assert.deepEqual(pinned.dev.breg, [[statisticsBase + '/releases/2026-Q1/versions/1', ...releaseRole]])
})

test('the stand-in Session forwards only under a service role the statistics fixture declares', { skip }, async t => {
  const sides = await statisticsSides()
  const swapped = structuredClone(sides.manifest)
  swapped.functionServiceProducts['release-summary'].role = 'exact-reader'
  const session = await startServiceSession({ manifest: swapped, breg: sides.births.origin })
  t.after(() => session.close())
  assert.throws(() => session.machineCall('release-summary', 'statistics-client'), /does not declare/u)
  assert.throws(() => sides.deployed.machineCall('unlisted-summary', 'statistics-client'), /does not declare/u)
})

test('a machine function tells a withdrawn release version from a missing one', { skip }, async () => {
  const sides = await statisticsSides()
  const withdrawn = await statisticsRead(sides, 'release-summary', { read: 'version', period: '2026-Q1', version: '2' })
  const missing = await statisticsRead(sides, 'release-summary', { read: 'version', period: '2026-Q1', version: '3' })
  assert.deepEqual(withdrawn.ref, withdrawn.dev)
  assert.deepEqual(missing.ref, missing.dev)
  assert.deepEqual([withdrawn.dev.status, withdrawn.dev.body], [200, { status: 410, reason: 'status' }])
  assert.deepEqual([missing.dev.status, missing.dev.body], [200, { status: 404, reason: 'status' }])
})

test('the exact role reads an ended period exactly, and the release role is refused :exact', { skip }, async () => {
  const sides = await statisticsSides()
  const exact = await statisticsRead(sides, 'exact-summary', { read: 'exact', period: '2026-Q1' })
  assert.deepEqual(exact.ref, exact.dev)
  assert.deepEqual(exact.dev.body, documentIdentity(sides.births.documentFor('2026-Q1', { exact: 'exact-reader' })))
  assert.deepEqual(exact.dev.breg, [[statisticsBase + ':exact', ...exactRole]])

  const refused = await statisticsRead(sides, 'release-summary', { read: 'exact', period: '2026-Q1' })
  assert.deepEqual(refused.ref, refused.dev)
  assert.deepEqual(refused.dev.body, { status: 403, reason: 'status' })
  assert.deepEqual(refused.dev.breg, [[statisticsBase + ':exact', ...releaseRole]])
  // Nor does the exact role read releases.
  const releases = await statisticsRead(sides, 'exact-summary', { read: 'version', period: '2026-Q1', version: '1' })
  assert.deepEqual(releases.ref, releases.dev)
  assert.deepEqual(releases.dev.body, { status: 403, reason: 'status' })
})

test('a 5 MiB and an 8 MiB statistical document reach the function whole on both sides', { skip }, async () => {
  const sides = await statisticsSides()
  for (const period of ['2026-Q2', '2026-Q3']) {
    const read = await statisticsRead(sides, 'release-summary', { read: 'version', period, version: '1' })
    assert.deepEqual(read.ref, read.dev, period)
    const bytes = sides.births.documentFor(period, { version: 1 })
    assert.equal(bytes.length, period === '2026-Q2' ? 5 * mebibyte : 8 * mebibyte)
    assert.deepEqual(read.dev.body, documentIdentity(bytes), period)
  }
})

// Over BReg's 8 MiB document cap the two sides refuse in different places, and both before the
// function sees a document. rstack dev's gateway reads a product answer whole up to 8 MiB and
// answers a larger one 502 function.upstream-failed, which the generated client reports as the
// status it got. Session's pass door is an Envoy check that streams the answer, so the
// generated client's own 8 MiB response limit refuses it as too large. The difference is kept.
test('a statistical document over 8 MiB is refused on both sides before the function reads it', { skip }, async () => {
  const sides = await statisticsSides()
  const before = sides.logs.length
  const over = await statisticsRead(sides, 'release-summary', { read: 'version', period: '2026-Q4', version: '1' })
  assert.equal(sides.births.documentFor('2026-Q4', { version: 1 }).length, 8 * mebibyte + 1)
  assert.deepEqual(over.dev.breg, over.ref.breg)
  assert.deepEqual([over.dev.status, over.dev.body], [200, { status: 502, reason: 'status' }])
  assert.deepEqual([over.ref.status, over.ref.body], [200, { status: 200, reason: 'too-large' }])
  assert.deepEqual(sides.logs.slice(before).map(line => line.replace(/[0-9a-f]{32}/u, '<call id>')),
    ['Function release-summary call <call id>: a call to births could not complete.'])
})
