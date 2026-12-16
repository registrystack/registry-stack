import { strict as assert } from 'node:assert'
import crypto from 'node:crypto'
import http from 'node:http'
import { createServer, request as httpRequest } from 'node:http'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { gzipSync } from 'node:zlib'
import problemMarkers from '../../../../crates/registry-session/tests/fixtures/function-problem-markers.json' with { type: 'json' }
import {
  functionCallHeaders as clientCallHeaders, functionDoorHeaders as clientDoorHeaders, createFunctionInvoker,
} from '../../core.ts'
import { createCallPasses, functionCallHeaders, functionDoorHeaders, startCallListener } from '../call-pass.mjs'
import { compileRoutes, startPreviewGateway } from '../gateway.mjs'
import { functionHostAuthorizer, maxRequestBodySize, previewNotStartedHeader, startFunctionHost } from '../host.mjs'

// A function the gateway admits gets a call pass, never the actor's token. It
// reaches its declared products on the run's internal listener with that pass,
// and the gateway swaps it for the actor's own credential for each product.

const hostKey = 'synthetic-function-host-key-0123456789abcdefghij'
// A credential shaped as a token that names someone. The gateway never reads a person from it.
const officerToken = 'Bearer ' + [{ alg: 'none' }, { sub: 'credential-subject', iss: 'https://credential.example' }, 'signature']
  .map(part => typeof part === 'string' ? part : Buffer.from(JSON.stringify(part)).toString('base64url')).join('.')
// A call ID is 32 lower-case hex, the call's W3C trace ID.
const callIdShape = /^[0-9a-f]{32}$/u
// The person the run names for the officer gateway, and the caller the gateway sends for them, as
// the session service does. The preview stores no sign-in claims.
const officer = { subject: 'officer-subject', issuer: 'https://issuer.example', signInKind: 'officer' }
const officerCaller = {
  kind: 'person', via: 'page',
  person: { subject: 'officer-subject', issuer: 'https://issuer.example', signInKind: 'officer', claims: {} },
}
const passShape = /^rsp1_[a-z2-7]{8}_[A-Za-z0-9_-]{43}$/u
const callerOf = value => value === undefined ? undefined : JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
const declaration = 'a'.repeat(64)
const swapHeaders = { [functionDoorHeaders.authority]: 'caller',
  [functionDoorHeaders.declarationDigest]: declaration, [functionDoorHeaders.bundleDigest]: 'b'.repeat(64) }
const permitsPath = '/products/permits/v1/records/permit-applications'
// The status, the session service's answer marker and the problem code of a refusal.
const refusal = async answer => [answer.status, answer.headers.get('registry-session-answer'), (await answer.json()).code]

async function listen(t, handle) {
  const server = createServer(handle)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  return 'http://127.0.0.1:' + server.address().port
}

// One product upstream that records each call and answers with JSON.
async function product(t, answer = () => ({ status: 200, body: '{}' })) {
  const seen = []
  const origin = await listen(t, async (request, response) => {
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    const call = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks).toString() }
    seen.push(call)
    const { status, body, headers = {} } = await answer(call)
    response.writeHead(status, { 'content-type': 'application/json', ...headers }).end(body)
  })
  return { origin, seen }
}

// A run with one officer gateway, its function host and the internal listener.
async function functionRun(t, {
  handlers, products, functionProducts, functionProductAliases, functionTimeouts, functionActors, person = officer, passes = createCallPasses(),
  functionServiceProducts, serviceProducts, declarationDigest = declaration,
}) {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-call-pass-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const logs = []
  const log = message => logs.push(message)
  const internal = await startCallListener({ passes, log })
  t.after(() => internal.close())
  const host = await startFunctionHost(new Map(Object.entries(handlers)), {
    authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), machineFunctions: new Set(), functionTimeouts, log,
  })
  t.after(() => host.close())
  const gateway = await startPreviewGateway({
    origin: null, port: 0, application: host.origin, functionKey: hostKey, publicDirectory: root,
    preview: {
      page: '/', functions: Object.keys(handlers), actors: { officer: {}, applicant: {} }, ...(functionActors && { functionActors }),
    },
    actor: 'officer', products, passes, functionProducts, functionProductAliases, functionTimeouts, person, log,
    functionServiceProducts, serviceProducts, declarationDigest,
  })
  t.after(() => gateway.close())
  const page = (path, { method = 'POST', headers = {}, body, redirect } = {}) => fetch(gateway.origin + path, {
    method, body, redirect, headers: { origin: gateway.origin, 'registry-client': 'page', ...headers },
  })
  const internalCall = (pass, path, init = {}) => fetch(internal.origin + path, {
    ...init, headers: { ...(path.startsWith('/products/') ? swapHeaders : {}), ...(pass === undefined ? {} : { authorization: 'Bearer ' + pass }), ...init.headers },
  })
  const release = (pass, headers = {}) => internalCall(pass, '/registry-call-pass', { method: 'DELETE', headers })
  return { gateway, internal, host, page, internalCall, release, logs }
}

test('a service identity read failure logs its cause and audience without the credential', async t => {
  const declarationDigest = 'd'.repeat(64)
  const unavailable = Object.assign(new Error('synthetic-credential-should-stay-private'), { code: 'EACCES' })
  const product = { origin: 'http://127.0.0.1:9', profile: null, allows: () => true, authorization: () => 'synthetic' }
  const run = await functionRun(t, {
    handlers: { draft: async request => {
      const refused = await fetch(run.internal.origin + '/products/permits/v1/records', {
        headers: {
          authorization: 'Bearer ' + request.headers.get(functionCallHeaders.pass),
          'registry-function-authority': 'service', 'registry-declaration-digest': declarationDigest,
          'registry-bundle-digest': 'b'.repeat(64),
        },
      })
      assert.deepEqual([refused.status, refused.headers.get('registry-session-answer'),
        refused.headers.get('cache-control'), refused.headers.get('content-type')],
      [503, '1', 'no-store', 'application/problem+json'])
      assert.deepEqual(await refused.json(), {
        type: 'https://id.registrystack.org/problems/registry-platform/session/unavailable',
        title: 'Session service unavailable', status: 503, code: 'session.unavailable',
      })
      return new Response(null, { status: 204 })
    } },
    products: { permits: product }, functionProducts: {}, declarationDigest,
    functionServiceProducts: { draft: { role: 'writer', products: ['permits'] } },
    serviceProducts: { writer: { permits: { ...product, audience: 'urn:example:\r\n\t\u009b\u2029permits',
      authorization: () => { throw unavailable } } } },
  })
  assert.equal((await run.page('/api/functions/draft')).status, 204)
  assert.equal(run.logs.length, 1)
  assert.match(run.logs[0], /writer.*urn:example:permits.*EACCES/u)
  assert.doesNotMatch(run.logs[0], /[\p{Cc}\u2028\u2029]|synthetic-credential-should-stay-private/u)
})

const officerProducts = (bregOrigin, caseworkOrigin, extra = {}) => ({
  permits: { origin: bregOrigin, profile: 'permit-reader', authorization: () => officerToken, allows: compileRoutes({}) },
  casework: { origin: caseworkOrigin, profile: 'permit-officer', authorization: () => 'Bearer officer.casework',
    allows: compileRoutes({}), ...extra },
})

test('the preview distinguishes a missing function host from a lost answer', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-down-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const peer = createServer(request => request.socket.destroy())
  await new Promise(resolve => peer.listen(0, '127.0.0.1', resolve))
  const application = 'http://127.0.0.1:' + peer.address().port
  const gateway = await startPreviewGateway({
    origin: null, port: 0, application, publicDirectory: root, preview: { page: '/', functions: ['draft'], breg: {} },
    person: officer, products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'), log() {},
  })
  t.after(() => gateway.close())
  const call = () => fetch(gateway.origin + '/api/functions/draft', {
    method: 'POST', headers: { origin: gateway.origin, 'registry-client': 'page' },
  })
  const assertAnswer = async (response, status, code, expected, retryAfter) => {
    assert.equal(response.status, status)
    assert.equal(response.headers.get('content-type'), 'application/problem+json')
    assert.equal(response.headers.get('retry-after'), retryAfter)
    const id = response.headers.get(functionCallHeaders.id)
    assert.match(id ?? '', callIdShape)
    const body = await response.json()
    assert.deepEqual([body.code, body.traceId], [code, id])
    assert.deepEqual({
      outcomeUnknown: body.outcomeUnknown, marker: response.headers.get(problemMarkers.header),
    }, expected)
  }
  try {
    await assertAnswer(await call(), 502, 'function.upstream-failed', problemMarkers.cases.upstreamFailure, null)
  } finally {
    await new Promise(resolve => peer.close(resolve))
  }
  await assertAnswer(await call(), 503, 'function.not-started', problemMarkers.cases.notStarted, '1')
})

test('the preview names the call headers as the client package does', () => {
  assert.deepEqual({ ...functionCallHeaders }, { ...clientCallHeaders })
  assert.deepEqual({ ...functionCallHeaders }, {
    pass: 'registry-call-pass', id: 'registry-call-id', timeout: 'registry-call-timeout', caller: 'registry-call-caller',
  })
  assert.deepEqual({ ...functionDoorHeaders }, { ...clientDoorHeaders })
  assert.deepEqual({ ...functionDoorHeaders }, {
    authority: 'registry-function-authority', declarationDigest: 'registry-declaration-digest',
    bundleDigest: 'registry-bundle-digest', status: 'registry-function-status',
    productRefused: 'registry-function-product-refused',
  })
})

test('a function declaring two products calls both through its pass', async t => {
  const breg = await product(t, () => ({ status: 200, body: '{"items":[]}' }))
  const casework = await product(t, () => ({ status: 200, body: '{"items":[],"nextCursor":null}' }))
  const received = []
  const { page, internal, logs } = await functionRun(t, {
    handlers: {
      'list-queue': async request => {
        received.push(Object.fromEntries(request.headers))
        const pass = request.headers.get(functionCallHeaders.pass)
        // The binding's own headers toward the pass door, and a trace context of the function's own.
        const call = path => fetch(internal.origin + path, {
          headers: {
            authorization: 'Bearer ' + pass, [functionDoorHeaders.authority]: 'caller',
            [functionDoorHeaders.declarationDigest]: 'a'.repeat(64), [functionDoorHeaders.bundleDigest]: 'b'.repeat(64),
            traceparent: '00-' + 'c'.repeat(32) + '-' + 'd'.repeat(16) + '-01',
          },
        })
        const answers = await Promise.all([call(permitsPath), call('/products/casework/v1/review-results?limit=5')])
        return Response.json({ statuses: answers.map(answer => answer.status), bodies: await Promise.all(answers.map(a => a.json())) })
      },
    },
    products: officerProducts(breg.origin, casework.origin),
    functionProducts: { 'list-queue': ['permits', 'casework'] },
  })
  const sentAt = Date.now()
  const answer = await page('/api/functions/list-queue', {
    headers: { cookie: 'Registry-Session=browser', authorization: 'Bearer browser.value', traceparent: '00-' + 'e'.repeat(32) + '-' + 'f'.repeat(16) + '-01' },
  })
  const receivedAt = Date.now()
  assert.equal(answer.status, 200)
  assert.deepEqual(await answer.json(), { statuses: [200, 200], bodies: [{ items: [] }, { items: [], nextCursor: null }] })
  // Each product saw the actor's own credential and pinned profile, never the pass.
  assert.deepEqual(breg.seen.map(call => [call.url, call.headers.authorization]), [
    ['/v1/records/permit-applications?accessProfile=permit-reader', officerToken],
  ])
  assert.deepEqual(casework.seen.map(call => [call.url, call.headers.authorization]), [
    ['/v1/review-results?limit=5&accessProfile=permit-officer', 'Bearer officer.casework'],
  ])
  // The function host got the pass, the call's own headers and the caller, and no credential.
  const [headers] = received
  const id = headers[functionCallHeaders.id]
  assert.match(headers[functionCallHeaders.pass], passShape)
  assert.match(id, callIdShape)
  // The call ID is the trace ID: the gateway replaces the page's trace context with the call's.
  assert.match(headers.traceparent, new RegExp('^00-' + id + '-[0-9a-f]{16}-01$', 'u'))
  // The time left, in milliseconds, which the host reads on its own clock.
  const timeLeft = Number(headers[functionCallHeaders.timeout])
  assert.ok(Number.isSafeInteger(timeLeft) && timeLeft > 9_000 - (receivedAt - sentAt) && timeLeft <= 10_000, String(timeLeft))
  // The person is the one the run names, never the subject of the actor's credential.
  assert.deepEqual(callerOf(headers[functionCallHeaders.caller]), officerCaller)
  assert.deepEqual(Object.keys(headers).filter(name => name.startsWith('registry-call-')).sort(),
    Object.values(functionCallHeaders).sort())
  for (const name of ['authorization', 'cookie', 'x-registry-preview-function']) assert.equal(headers[name], undefined, name)
  // Each product got the call's trace context, never the function's, and none of the binding's own headers.
  for (const call of [...breg.seen, ...casework.seen]) {
    assert.match(call.headers.traceparent, new RegExp('^00-' + id + '-[0-9a-f]{16}-01$', 'u'))
    assert.deepEqual(Object.keys(call.headers).filter(name => name.startsWith('registry-')), [])
  }
  assert.deepEqual(logs, [])
})

test('the function door routes an authored product reference to that actor\'s checked runtime', async t => {
  const evidence = await product(t)
  const route = { origin: evidence.origin, profile: null, allows: () => false,
    authorization: async () => 'Bearer synthetic.evidence' }
  const { page, internal } = await functionRun(t, {
    handlers: { check: async request => {
      const headers = { ...swapHeaders, authorization: 'Bearer ' + request.headers.get(functionCallHeaders.pass) }
      const accepted = await fetch(internal.origin + '/products/evidence/.well-known/jwks.json', { headers })
      const refused = await fetch(internal.origin + '/products/resident-claims/.well-known/jwks.json', { headers })
      return Response.json([accepted.status, refused.status])
    } },
    products: { 'resident-claims': route },
    functionProducts: { check: ['evidence'] },
    functionProductAliases: new Map([['evidence', 'resident-claims']]),
  })
  assert.deepEqual(await (await page('/api/functions/check')).json(), [200, 403])
  assert.deepEqual(evidence.seen.map(call => [call.url, call.headers.authorization]),
    [['/.well-known/jwks.json', 'Bearer synthetic.evidence']])
  assert.equal((await page('/registry/resident-claims/.well-known/jwks.json', { method: 'GET' })).status, 404)
})

test('a local function pass preserves BReg parties pagination without adding accessProfile', async t => {
  const breg = await product(t)
  const path = '/v1/acting-for/parties?limit=5&cursor=next_page'
  const { page, internalCall, logs } = await functionRun(t, {
    handlers: { check: async request => {
      const pass = request.headers.get(functionCallHeaders.pass)
      const parties = '/products/permits' + path
      const denied = await internalCall(pass, parties + '&accessProfile=other')
      const record = await internalCall(pass, permitsPath)
      const list = await internalCall(pass, parties)
      return Response.json([await refusal(denied), record.status, list.status])
    } },
    products: { permits: { kind: 'breg', origin: breg.origin, profile: 'permit-reader', allows: () => false,
      authorization: () => officerToken } },
    functionProducts: { check: ['permits'] },
  })
  assert.deepEqual(await (await page('/api/functions/check')).json(), [[403, '1', 'session.refused'], 200, 200])
  assert.equal(logs.length, 1)
  assert.match(logs[0], /^Function check call [0-9a-f]{32}: a call to permits was refused\.$/u)
  assert.ok(breg.seen.every(call => call.headers.authorization === officerToken))
  assert.deepEqual(breg.seen.map(call => [call.method, call.url]), [
    ['GET', '/v1/records/permit-applications?accessProfile=permit-reader'],
    ['GET', path],
  ])
})

test('Scheduling receives its pinned profile only on routes that select one', async t => {
  const scheduling = await product(t)
  const { page, internal } = await functionRun(t, {
    handlers: { check: async request => {
      const headers = { ...swapHeaders, authorization: 'Bearer ' + request.headers.get(functionCallHeaders.pass) }
      for (const path of ['/v1/availability?offering=clinic', '/v1/operational/appointments?service=clinic']) {
        await fetch(internal.origin + '/products/scheduling' + path, { headers })
      }
      return new Response(null, { status: 204 })
    } },
    products: { scheduling: { kind: 'scheduling', origin: scheduling.origin, profile: 'scheduler', allows: () => false,
      authorization: async () => 'Bearer synthetic.scheduling' } },
    functionProducts: { check: ['scheduling'] },
  })
  assert.equal((await page('/api/functions/check')).status, 204)
  assert.deepEqual(scheduling.seen.map(call => call.url),
    ['/v1/availability?offering=clinic', '/v1/operational/appointments?service=clinic&accessProfile=scheduler'])
})

test('a page call names only the person the run names, and a page cannot send a call header', async t => {
  const breg = await product(t)
  const received = []
  const { page } = await functionRun(t, {
    handlers: {
      who: request => {
        received.push([request.headers.get(functionCallHeaders.caller), request.headers.get(functionCallHeaders.pass)])
        return new Response(null, { status: 204 })
      },
    },
    products: officerProducts(breg.origin, 'http://127.0.0.1:9'),
    functionProducts: { who: ['permits'] },
  })
  // The gateway removes every call header a page sends, in any letter case, and sets its own.
  const forged = Buffer.from(JSON.stringify({ kind: 'service', via: 'machine', role: null })).toString('base64url')
  const answer = await page('/api/functions/who', {
    headers: { 'Registry-Call-Caller': forged, 'registry-call-pass': 'rsp1_forged', 'REGISTRY-CALL-ROUND': '2' },
  })
  assert.equal(answer.status, 204)
  assert.equal(received.length, 1)
  assert.deepEqual(callerOf(received[0][0]), officerCaller)
  assert.match(received[0][1], passShape)
})

test('every answer to a page function call carries its call id, which the function cannot set', async t => {
  const breg = await product(t)
  const callId = answer => answer.headers.get(functionCallHeaders.id)
  const run = options => functionRun(t, {
    products: officerProducts(breg.origin, 'http://127.0.0.1:9'), functionProducts: { who: ['permits'] }, ...options,
  })
  const received = []
  const { page, gateway } = await run({
    handlers: {
      who: request => {
        received.push(request.headers.get(functionCallHeaders.id))
        return new Response(null, {
          status: 204, headers: { [functionCallHeaders.id]: 'forged', 'Registry-Call-Pass': 'forged', 'registry-call-round': '2' },
        })
      },
    },
  })
  const answers = [await page('/api/functions/who'), await page('/api/functions/who')]
  assert.deepEqual(answers.map(answer => answer.status), [204, 204])
  // The answer names the call the function was given, never the id the function wrote, and
  // carries no other call header.
  assert.deepEqual(answers.map(callId), received)
  assert.ok(received.every(id => callIdShape.test(id)) && received[0] !== received[1], JSON.stringify(received))
  for (const answer of answers) {
    assert.deepEqual([...answer.headers.keys()].filter(name => name.startsWith('registry-call-')), [functionCallHeaders.id])
  }

  // The function's own failure, the gateway's refusals and its timeout name the call too.
  const failing = await run({ handlers: { who: () => { throw new Error('synthetic failure') } } })
  const refusing = await run({ handlers: { who: () => new Response(null) }, functionActors: { who: ['applicant'] } })
  const passes = createCallPasses()
  const busy = await run({ handlers: { who: () => new Response(null) }, passes: { ...passes, mint: () => undefined } })
  const slow = await run({ handlers: { who: () => delay(300).then(() => new Response(null)) }, functionTimeouts: { who: 100 } })
  for (const [{ page: call }, status] of [[failing, 500], [refusing, 403], [busy, 503], [slow, 504]]) {
    const answer = await call('/api/functions/who')
    assert.equal(answer.status, status)
    assert.match(callId(answer) ?? '', callIdShape, String(status))
  }

  // An answer the gateway gives before it routes a call to a function names none.
  const notFromPage = await fetch(gateway.origin + '/api/functions/who', { method: 'POST' })
  assert.equal(notFromPage.status, 403)
  const unknown = await page('/api/functions/elsewhere')
  assert.equal(unknown.status, 404)
  assert.deepEqual([callId(notFromPage), callId(unknown)], [null, null])
})

test('the gateway refuses to start with person facts it could not send', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-person-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  for (const person of [
    {}, { issuer: 'https://issuer.example', signInKind: 'officer' }, { subject: 'officer-subject', signInKind: 'officer' },
    { ...officer, signInKind: undefined }, { ...officer, subject: '' },
    { ...officer, subject: 'officer\nsubject' }, { ...officer, issuer: 7 }, { ...officer, issuer: '' }, { ...officer, issuer: null },
    { ...officer, issuer: undefined }, { ...officer, roles: ['officer'] }, { ...officer, iss: 'https://issuer.example' }, 'officer-subject',
  ]) {
    await assert.rejects(startPreviewGateway({
      origin: null, port: 0, application: 'http://127.0.0.1:9', functionKey: hostKey, publicDirectory: root,
      preview: { page: '/', functions: ['who'], actors: { officer: {} } }, actor: 'officer',
      products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'), person,
    }), /The preview person needs a subject, an issuer and a sign-in kind\./u, JSON.stringify(person))
  }
  // A page function acts for a person, so a gateway that serves one needs a person.
  for (const person of [null, undefined]) {
    await assert.rejects(startPreviewGateway({
      origin: null, port: 0, application: 'http://127.0.0.1:9', functionKey: hostKey, publicDirectory: root,
      preview: { page: '/', functions: ['who'], actors: { officer: {} } }, actor: 'officer',
      products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'), person,
    }), /A page function acts for the person the preview signs in as\. Name preview\.actor in dev\.yaml\./u)
  }
})

test('the pass listener writes one log line per refusal or delivery failure', async t => {
  const errors = t.mock.method(console, 'error', () => {})
  const passes = createCallPasses()
  const callId = '1'.repeat(32)
  const pass = passes.mint({
    owner: 'fixture', functionName: 'pro\r\nb\u001b\u0085\u2028e', callId, declarationDigest: declaration,
    deadline: performance.now() + 10_000, products: ['permits'],
    forward: async () => { throw new Error('fixture delivery failed') },
  })
  const listener = await startCallListener({ passes })
  t.after(() => listener.close())
  const headers = { ...swapHeaders, authorization: 'Bearer ' + pass }
  assert.deepEqual(await refusal(await fetch(listener.origin + '/products/other/v1/records', { headers })),
    [403, '1', 'session.refused'])
  assert.deepEqual(await refusal(await fetch(listener.origin + permitsPath, { headers })),
    [502, '1', 'session.upstream-unavailable'])
  assert.deepEqual(errors.mock.calls.map(call => call.arguments), [
    ['Function probe call ' + callId + ': a call to other was refused.'],
    ['Function probe call ' + callId + ': a call to permits could not complete.'],
  ])
})

test('a pass is refused once released, past its deadline, for an undeclared product and on the public listener', async t => {
  const breg = await product(t)
  const casework = await product(t)
  const passes = []
  const outcomes = []
  let lateDone
  const late = new Promise(resolve => { lateDone = resolve })
  const publicPermits = '/registry/permits/v1/records/permit-applications'
  const run = await functionRun(t, {
    handlers: {
      probe: async request => {
        const pass = request.headers.get(functionCallHeaders.pass)
        passes.push(pass)
        const status = async (url, headers) => (await fetch(url, { headers })).status
        const bearer = { ...swapHeaders, authorization: 'Bearer ' + pass }
        outcomes.push(
          ['declared', await status(run.internal.origin + permitsPath, bearer)],
          ['undeclared', await status(run.internal.origin + '/products/casework/v1/review-results', bearer)],
          ['unknown product', await status(run.internal.origin + '/products/elsewhere/v1/records', bearer)],
          ['outside the products', await status(run.internal.origin + '/registry/permits/v1/records/permit-applications', bearer)],
          ['with a cookie', await status(run.internal.origin + permitsPath, { ...bearer, cookie: 'theme=dark' })],
          ['with a source profile', await status(run.internal.origin + permitsPath, { ...bearer, 'registry-source-profile': 'permit-reader' })],
          ['public as bearer', await status(run.gateway.origin + publicPermits, bearer)],
          // The gateway removes a call header from a page's request, so a pass sent
          // there admits nothing: this actor has no such public route.
          ['public as call header', await status(run.gateway.origin + publicPermits, {
            'registry-client': 'page', [functionCallHeaders.pass]: pass,
          })],
        )
        return new Response(null, { status: 204 })
      },
      slow: async request => {
        const pass = request.headers.get(functionCallHeaders.pass)
        passes.push(pass)
        await delay(450)
        lateDone(await refusal(await fetch(run.internal.origin + permitsPath, { headers: { authorization: 'Bearer ' + pass } })))
        return new Response(null, { status: 204 })
      },
    },
    products: officerProducts(breg.origin, casework.origin),
    functionProducts: { probe: ['permits'], slow: ['permits'] },
    functionTimeouts: { slow: 300 },
  })
  assert.equal((await run.page('/api/functions/probe')).status, 204)
  assert.deepEqual(outcomes, [
    ['declared', 200], ['undeclared', 403], ['unknown product', 403], ['outside the products', 403],
    ['with a cookie', 403], ['with a source profile', 403], ['public as bearer', 403], ['public as call header', 404],
  ])
  // The pass outlives the answer, for work the function keeps doing, until the
  // function host releases it.
  assert.equal((await run.internalCall(passes[0], permitsPath)).status, 200)
  // Only the release path gives a pass back, and only with DELETE.
  assert.deepEqual(await refusal(await run.internalCall(passes[0], '/pass', { method: 'DELETE' })), [403, '1', 'session.refused'])
  assert.deepEqual(await refusal(await run.internalCall(passes[0], '/registry-call-pass')), [403, '1', 'session.refused'])
  const released = await run.release(passes[0], { [functionDoorHeaders.bundleDigest]: 'b'.repeat(64), [functionDoorHeaders.status]: '204' })
  assert.deepEqual([released.status, released.headers.get('registry-session-answer'), await released.text()], [204, '1', ''])
  // An ended pass is refused as ended, and releasing it again is still a success.
  assert.deepEqual(await refusal(await run.internalCall(passes[0], permitsPath)), [403, '1', 'session.call-ended'])
  assert.equal((await run.release(passes[0])).status, 204)
  // A pass of this shape that the run never minted has ended too. One of another run restarted.
  const unknown = 'rsp1_' + passes[0].slice(5, 13) + '_' + 'A'.repeat(43)
  const otherBoot = 'rsp1_' + (passes[0].slice(5, 13) === 'aaaaaaaa' ? 'bbbbbbbb' : 'aaaaaaaa') + '_' + 'A'.repeat(43)
  assert.deepEqual(await refusal(await run.internalCall(unknown, permitsPath)), [403, '1', 'session.call-ended'])
  const restarted = await run.internalCall(otherBoot, permitsPath)
  assert.equal(restarted.headers.get('retry-after'), '1')
  assert.deepEqual(await refusal(restarted), [503, '1', 'session.restarted'])
  assert.equal((await run.release(unknown)).status, 204)
  assert.equal((await run.release(otherBoot)).status, 204)
  // A bearer that is not a pass, none, or two, is refused, on a product call and on release alike.
  for (const authorization of [undefined, 'Bearer', 'Bearer ' + passes[0] + 'x', 'Basic ' + passes[0], 'Bearer rcp_' + 'A'.repeat(43),
    ['Bearer ' + passes[1], 'Bearer ' + passes[1]]]) {
    const headers = [authorization].flat().filter(value => value !== undefined).map(value => ['authorization', value])
    for (const [path, method] of [[permitsPath, 'GET'], ['/registry-call-pass', 'DELETE']]) {
      const answer = await rawRequest(run.internal.origin, path, method, headers)
      assert.deepEqual(answer, [403, '1', 'session.refused'], JSON.stringify(authorization) + ' ' + method)
    }
  }
  // Past its deadline the call answers as timed out, and the pass no longer works.
  const timedOut = await run.page('/api/functions/slow')
  assert.equal(timedOut.status, 504)
  assert.deepEqual(await late, [403, '1', 'session.call-ended'])
  // Only the declared calls while the pass lived reached the product, with the actor's credential.
  assert.equal(breg.seen.length, 2)
  for (const call of breg.seen) {
    assert.equal(call.headers.authorization, officerToken)
    assert.deepEqual(Object.keys(call.headers).filter(name => name.startsWith('registry-call-')), [])
  }
  assert.equal(casework.seen.length, 0)
  // Logs name the function and its call, and never a pass.
  assert.ok(run.logs.some(line => /^Function probe call [0-9a-f]{32}: a call to casework was refused\.$/u.test(line)), run.logs.join('\n'))
  assert.ok(run.logs.some(line => /^Function slow call [0-9a-f]{32} did not answer in time\.$/u.test(line)), run.logs.join('\n'))
  for (const pass of passes) assert.ok(!run.logs.some(line => line.includes(pass)))
})

// Sends one request with the header pairs exactly as given, repeated ones
// included, and answers the status, the answer marker and the problem code.
function rawRequest(origin, path, method, headers) {
  return new Promise((resolve, reject) => {
    // A header list given as pairs gets no Host header of its own.
    const raw = ['host', new URL(origin).host]
    for (const [name, value] of headers) raw.push(name, value)
    const sent = httpRequest(origin + '/', { path, method, headers: raw }, answer => {
      const chunks = []
      answer.on('data', chunk => chunks.push(chunk))
      answer.once('end', () => {
        const body = Buffer.concat(chunks).toString()
        resolve([answer.statusCode, answer.headers['registry-session-answer'] ?? null, body ? JSON.parse(body).code : null])
      })
    })
    sent.once('error', reject)
    sent.end()
  })
}

// Sends a path exactly as written, which fetch would normalise first.
function rawCall(origin, path, pass) {
  return new Promise((resolve, reject) => {
    const sent = httpRequest(origin + '/', { path, headers: { ...swapHeaders, authorization: 'Bearer ' + pass } }, answer => {
      answer.resume()
      answer.once('end', () => resolve(answer.statusCode))
    })
    sent.once('error', reject)
    sent.end()
  })
}

test('the internal listener refuses a product path the product could read as another path', async t => {
  const breg = await product(t)
  const outcomes = []
  const run = await functionRun(t, {
    handlers: {
      paths: async request => {
        const pass = request.headers.get(functionCallHeaders.pass)
        for (const path of [
          '/products/permits/v1/records/permit-applications',
          '/products/permits/v1/records/./permit-applications',
          '/products/permits/v1/records/../records/permit-applications',
          '/products/permits/../casework/v1/review-results',
          '/products/permits/v1//records/permit-applications',
          '/products/permits/v1/records/permit-applications/',
          '/products/permits/v1/records%2Fpermit-applications',
          '/products/permits/v1/records%2fpermit-applications',
          '/products/permits/v1/records%5Cpermit-applications',
          '/products/permits/v1/records/%2E%2E/permit-applications',
          '/products/permits/v1/records/%2e/permit-applications',
          '/products/permits/v1/records/%252Fpermit-applications',
          '/products/permits/v1\\records/permit-applications',
          '/products/permits/v1/records/%C0%AFpermit-applications',
        ]) outcomes.push([path, await rawCall(run.internal.origin, path, pass)])
        return new Response(null, { status: 204 })
      },
    },
    products: officerProducts(breg.origin, 'http://127.0.0.1:9'),
    functionProducts: { paths: ['permits', 'casework'] },
  })
  assert.equal((await run.page('/api/functions/paths')).status, 204)
  const [allowed, ...refused] = outcomes
  assert.deepEqual(allowed, ['/products/permits/v1/records/permit-applications', 200])
  for (const [path, status] of refused) assert.equal(status, 403, path)
  assert.deepEqual(breg.seen.map(call => call.url), ['/v1/records/permit-applications?accessProfile=permit-reader'])
})

test('the internal listener itself forwards only a path whose segments mean what they say', async t => {
  const passes = createCallPasses()
  const forwarded = []
  const logs = []
  const internal = await startCallListener({ passes, log: message => logs.push(message) })
  t.after(() => internal.close())
  const pass = passes.mint({
    owner: 'officer', functionName: 'paths', callId: 'call-1', products: ['permits'], declarationDigest: declaration, deadline: performance.now() + 60_000,
    forward: async (_request, response, product, path, query) => {
      forwarded.push([product, path, query])
      response.writeHead(204).end()
    },
  })
  const refused = [
    '/products/permits/v1/records/./permit-applications', '/products/permits/v1/records/../permit-applications',
    '/products/permits/v1//records', '/products/permits/v1/records/', '/products/permits//v1/records',
    '/products/permits/v1/records%2Fpermit-applications', '/products/permits/v1/records%2fpermit-applications',
    '/products/permits/v1/records%5Cpermit-applications', '/products/permits/v1/records%5cpermit-applications',
    '/products/permits/v1/records/%2E%2E/permit-applications', '/products/permits/v1/records/%2e',
    '/products/permits/v1/records/%25', '/products/permits/v1/records/%252F', '/products/permits/v1\\records',
    '/products/permits/v1/records/%C0%AF', '/products/permits/v1/records/%E2%88', '/products/permits/v1/records/%G0',
  ]
  for (const path of refused) assert.equal(await rawCall(internal.origin, path, pass), 403, path)
  assert.deepEqual(forwarded, [])
  assert.equal(logs.length, refused.length)
  for (const line of logs) assert.equal(line, 'Function paths call call-1: a call to permits was refused.')
  // Ordinary percent-encoded bytes in a segment still pass, as written, with the query.
  assert.equal(await rawCall(internal.origin, '/products/permits/v1/records/permit%20applications?limit=5', pass), 204)
  assert.deepEqual(forwarded, [['permits', '/v1/records/permit%20applications', 'limit=5']])
})

test('the outbound function URL keeps the configured authority and the checked route', async t => {
  const run = await functionRun(t, {
    handlers: { probe: request => Response.json({ url: request.url }) },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
  })
  const nativeFetch = globalThis.fetch
  const outbound = []
  t.mock.method(globalThis, 'fetch', (target, options) => {
    if (String(target).startsWith(run.host.origin + '/')) {
      outbound.push({ target, redirect: options.redirect })
    }
    return nativeFetch(target, options)
  })
  const search = '?reference=https%3A%2F%2Fexample.invalid%2Freport'
  const path = '/api/functions/probe/report'
  const response = await run.page(path + search)
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { url: run.gateway.origin + path + search })
  assert.equal(outbound.length, 1)
  const [{ target, redirect }] = outbound
  assert.ok(target instanceof URL, 'The relay sends a URL constructed from the configured origin')
  assert.equal(target.origin, run.host.origin)
  assert.equal(target.pathname, '/functions/probe/report')
  assert.equal(target.search, search)
  assert.equal(redirect, 'manual')
})

test('a function call takes any method, subpaths and queries, with bodies up to 1 MiB', async t => {
  const seen = []
  const origins = new Set()
  const { gateway, page } = await functionRun(t, {
    handlers: {
      echo: async request => {
        const url = new URL(request.url)
        const body = new Uint8Array(await request.arrayBuffer())
        origins.add(url.origin)
        seen.push([request.method, url.pathname, url.search, body.length])
        return Response.json({ method: request.method }, { status: 201, headers: { location: '/items/42' } })
      },
    },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: {},
  })
  assert.equal(maxRequestBodySize, 1024 * 1024)
  const put = await page('/api/functions/echo/items/42?draft=true', { method: 'PUT', body: 'a'.repeat(maxRequestBodySize) })
  assert.equal(put.status, 201)
  assert.equal(put.headers.get('location'), '/items/42')
  assert.deepEqual(await put.json(), { method: 'PUT' })
  for (const method of ['GET', 'DELETE', 'PATCH']) {
    const answer = await page('/api/functions/echo?view=summary', { method, body: method === 'PATCH' ? '{}' : undefined })
    assert.equal(answer.status, 201, method)
  }
  assert.equal((await page('/api/functions/echo', { body: 'a'.repeat(maxRequestBodySize + 1) })).status, 413)
  assert.equal((await page('/api/functions/other')).status, 404)
  assert.deepEqual(seen, [
    ['PUT', '/api/functions/echo/items/42', '?draft=true', maxRequestBodySize],
    ['GET', '/api/functions/echo', '?view=summary', 0],
    ['DELETE', '/api/functions/echo', '?view=summary', 0],
    ['PATCH', '/api/functions/echo', '?view=summary', 2],
  ])
  // The handler sees the URL the page called.
  assert.deepEqual([...origins], [gateway.origin])
})

test('a function answer that redirects reaches the page as the function gave it', async t => {
  const { page } = await functionRun(t, {
    handlers: {
      moved: request => new Response('See the record', {
        status: Number(new URL(request.url).searchParams.get('status')),
        headers: { location: '/records/7', 'content-type': 'text/plain' },
      }),
    },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: {},
  })
  for (const status of [301, 302, 303, 307, 308]) {
    const answer = await page('/api/functions/moved?status=' + status, { redirect: 'manual' })
    assert.equal(answer.status, status)
    assert.equal(answer.headers.get('location'), '/records/7')
    assert.match(answer.headers.get('registry-call-id') ?? '', /^[0-9a-f]{32}$/u)
    assert.equal(await answer.text(), 'See the record')
  }
})

// The type of a function problem names its suffix under this prefix.
const functionProblem = 'https://id.registrystack.org/problems/registry-platform/function/'

test('a function answer past 4 MiB once decoded, or one that does not decode, answers 500 with a function problem', async t => {
  const answerSize = 4 * 1024 * 1024
  const { page, logs } = await functionRun(t, {
    handlers: {
      sized: request => new Response(new Uint8Array(Number(new URL(request.url).searchParams.get('bytes'))).fill(97)),
      packed: () => new Response(gzipSync(new Uint8Array(answerSize + 1)), { headers: { 'content-encoding': 'gzip' } }),
      corrupt: () => new Response('not a gzip stream', { headers: { 'content-encoding': 'gzip' } }),
    },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: {},
  })
  // An answer of 4 MiB exactly reaches the page.
  const largest = await page('/api/functions/sized?bytes=' + answerSize)
  assert.equal(largest.status, 200)
  assert.equal((await largest.arrayBuffer()).byteLength, answerSize)
  // One byte more is too large, sent as it is or compressed, and a body that does not decode fails.
  const tooLarge = ['answer-too-large', 'Function answer too large', "The function's answer exceeds 4 MiB."]
  const calls = []
  for (const [path, [suffix, title, detail]] of [
    ['sized?bytes=' + (answerSize + 1), tooLarge],
    ['packed', tooLarge],
    ['corrupt', ['failed', 'Function failed', "The function's answer could not be decoded."]],
  ]) {
    const answer = await page('/api/functions/' + path)
    const callId = answer.headers.get(functionCallHeaders.id)
    calls.push(callId)
    assert.equal(answer.status, 500, path)
    assert.match(callId ?? '', callIdShape)
    assert.equal(answer.headers.get('content-type'), 'application/problem+json')
    assert.equal(answer.headers.get('cache-control'), 'no-store')
    assert.equal(answer.headers.get('x-content-type-options'), 'nosniff')
    assert.deepEqual(await answer.json(), {
      type: functionProblem + suffix, title, status: 500, code: 'function.' + suffix, detail, traceId: callId, outcomeUnknown: true,
    })
  }
  assert.deepEqual(logs, [
    'Function sized call ' + calls[0] + ': its answer exceeds 4 MiB.',
    'Function packed call ' + calls[1] + ': its answer exceeds 4 MiB.',
    'Function corrupt call ' + calls[2] + ': its answer could not be decoded.',
  ])
})

test('a function answer cut at the call deadline reaches the page as the gateway\'s timeout', async t => {
  const { page, logs } = await functionRun(t, {
    handlers: {
      // As the binding does, the answer's body errors at the call's deadline, the time left the call names.
      endless: request => {
        const timeLeft = Number(request.headers.get(functionCallHeaders.timeout))
        return new Response(new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('first'))
            setTimeout(() => controller.error(new DOMException("The answer did not end by the call's deadline.", 'TimeoutError')),
              timeLeft)
          },
        }))
      },
    },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: {},
    functionTimeouts: { endless: 300 },
  })
  const started = performance.now()
  const answer = await page('/api/functions/endless')
  const elapsed = performance.now() - started
  const callId = answer.headers.get(functionCallHeaders.id)
  assert.equal(answer.status, 504)
  assert.ok(elapsed >= 290 && elapsed < 3000, String(elapsed))
  assert.match(callId ?? '', callIdShape)
  assert.equal(answer.headers.get('content-type'), 'application/problem+json')
  assert.equal(answer.headers.get('cache-control'), 'no-store')
  assert.equal(answer.headers.get('x-content-type-options'), 'nosniff')
  assert.deepEqual(await answer.json(), {
    type: functionProblem + 'timeout', title: 'Function timed out', status: 504, code: 'function.timeout',
    detail: 'The function did not answer in time.', traceId: callId, outcomeUnknown: true,
  })
  assert.deepEqual(logs, ['Function endless call ' + callId + ' did not answer in time.'])
})

test('an answer collected past the deadline fails even before the abort timer runs', async t => {
  const { gateway, host } = await functionRun(t, {
    handlers: { draft: () => new Response('unexpected') },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: {},
    functionTimeouts: { draft: 1000 },
  })
  const networkFetch = globalThis.fetch
  const now = performance.now.bind(performance)
  let collected = false
  t.mock.method(performance, 'now', () => now() + (collected ? 1001 : 0))
  t.mock.method(globalThis, 'fetch', (address, options) => {
    assert.equal(new URL(address).origin, host.origin)
    assert.ok(!options.signal.aborted)
    return new Response(new ReadableStream({
      pull(stream) {
        collected = true
        stream.enqueue(Buffer.from('late'))
        stream.close()
      },
    }))
  })
  const answer = await networkFetch(gateway.origin + '/api/functions/draft', {
    method: 'POST', headers: { origin: gateway.origin, 'registry-client': 'page' },
  })
  assert.equal(answer.status, 504)
  assert.equal((await answer.json()).code, 'function.timeout')
})

test('the gateway releases the pass from a function that the host did not start', async t => {
  const passes = createCallPasses({ limit: 1 })
  let seen = 0
  const { page } = await functionRun(t, {
    handlers: {
      draft: request => {
        seen++
        assert.match(request.headers.get(functionCallHeaders.pass) ?? '', passShape)
        return Response.json({ code: 'function.not-started' }, { status: 503, headers: {
          'retry-after': '1', [previewNotStartedHeader]: '1',
        } })
      },
    },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: {}, passes,
  })
  for (let index = 0; index < 2; index++) {
    const answer = await page('/api/functions/draft')
    assert.deepEqual([answer.status, answer.headers.get('retry-after'), (await answer.json()).code],
      [503, '1', 'function.not-started'])
    assert.equal(answer.headers.get(previewNotStartedHeader), null)
  }
  assert.equal(seen, 2)
})

test('the function gateway times out a slow upload before dispatching it', async t => {
  let ran = false
  const { gateway } = await functionRun(t, {
    handlers: { draft: () => { ran = true; return new Response(null) } },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: {},
    functionTimeouts: { draft: 100 },
  })
  const answer = await new Promise((resolve, reject) => {
    const upload = httpRequest(gateway.origin + '/api/functions/draft', {
      method: 'POST', headers: { origin: gateway.origin, 'registry-client': 'page' },
    }, async response => {
      try {
        const chunks = []
        for await (const chunk of response) chunks.push(chunk)
        resolve({ status: response.statusCode, callId: response.headers['registry-call-id'],
          marker: response.headers[problemMarkers.header] ?? null,
          problem: JSON.parse(Buffer.concat(chunks).toString()) })
      } catch (error) { reject(error) }
    })
    upload.once('error', reject)
    upload.setTimeout(3000, () => upload.destroy(new Error('The gateway did not end the upload.')))
    upload.write('partial')
  })
  assert.equal(answer.status, 504)
  assert.match(answer.callId, callIdShape)
  assert.deepEqual([answer.problem.code, answer.problem.traceId, answer.problem.outcomeUnknown, ran],
    ['function.timeout', answer.callId, false, false])
  assert.deepEqual({
    outcomeUnknown: answer.problem.outcomeUnknown, marker: answer.marker,
  }, problemMarkers.cases.deadlineBeforeDispatch)
})

test('a function answer keeps its own headers and cookies, but cannot set a session cookie or speak for the session service', async t => {
  const { page } = await functionRun(t, {
    handlers: {
      answer: request => {
        const headers = new Headers({ 'content-type': 'text/plain', 'x-trace': 'kept', 'registry-session-answer': '1',
          'x-fixture-call-id': request.headers.get(functionCallHeaders.id), 'registry-call-id': 'f'.repeat(32),
          'registry-call-timeout': '500' })
        for (const cookie of ['__Host-registry-session=forged; Path=/; Secure; HttpOnly', 'registry-session=forged',
          '__Host-registry-signin=forged; Path=/; Secure', 'registry-signin=forged', '__HOST-Registry-Session=forged; Path=/; Secure',
          'registry-session-00000000000040008000000000000123=forged; Path=/',
          '__host-registry-session-00000000000040008000000000000123=forged; Path=/',
          '__host-registry-signin-00000000000040008000000000000123=forged; Path=/',
          'rstack_dev_session_00000000000040008000000000000123=forged; Path=/',
          '__secure-rstack_dev_session_00000000000040008000000000000123=forged; Path=/',
          'rstack_dev_session_preference=harmless; Path=/', 'theme=dark; Path=/']) headers.append('set-cookie', cookie)
        return new Response('plain', { status: 200, headers })
      },
    },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: {},
  })
  const answer = await page('/api/functions/answer', { method: 'GET' })
  assert.equal(answer.status, 200)
  assert.equal(await answer.text(), 'plain')
  assert.equal(answer.headers.get('content-type'), 'text/plain')
  assert.equal(answer.headers.get('x-trace'), 'kept')
  assert.equal(answer.headers.get('x-content-type-options'), 'nosniff')
  assert.match(answer.headers.get(functionCallHeaders.id) ?? '', callIdShape)
  assert.equal(answer.headers.get(functionCallHeaders.id), answer.headers.get('x-fixture-call-id'))
  assert.equal(answer.headers.get(functionCallHeaders.timeout), null)
  assert.equal(answer.headers.get('registry-session-answer'), null)
  assert.deepEqual(answer.headers.getSetCookie(), ['rstack_dev_session_preference=harmless; Path=/', 'theme=dark; Path=/'])
})

test("a pass reaches Casework review routes with only the caller's Casework credential", async t => {
  const casework = await product(t, () => ({ status: 200, body: '{"items":[],"nextCursor":null}' }))
  const statuses = []
  const run = await functionRun(t, {
    handlers: {
      reviews: async request => {
        const pass = request.headers.get(functionCallHeaders.pass)
        for (const [method, path] of [
          ['GET', '/products/casework/v1/review-results?accessProfile=permit-officer'],
          ['GET', '/products/casework/v1/review-tasks?accessProfile=permit-officer'],
          ['HEAD', '/products/casework/v1/review-tasks'],
          ['GET', '/products/casework/v1/review-tasks/7E1A8F1C-0000-4000-8000-000000000001/context'],
          ['POST', '/products/casework/v1/review-tasks/7e1a8f1c-0000-4000-8000-000000000001/claim'],
        ]) {
          statuses.push([method, path, (await run.internalCall(pass, path, { method })).status])
        }
        return new Response(null, { status: 204 })
      },
    },
    products: officerProducts('http://127.0.0.1:9', casework.origin),
    functionProducts: { reviews: ['casework'] },
  })
  assert.equal((await run.page('/api/functions/reviews')).status, 204)
  assert.deepEqual(statuses.map(([, , status]) => status), [200, 200, 200, 200, 200])
  assert.deepEqual(casework.seen.map(call => [call.method, call.url, call.headers.authorization,
    call.headers['registry-source-authorization']]), [
    ['GET', '/v1/review-results?accessProfile=permit-officer', 'Bearer officer.casework', undefined],
    ['GET', '/v1/review-tasks?accessProfile=permit-officer', 'Bearer officer.casework', undefined],
    ['HEAD', '/v1/review-tasks?accessProfile=permit-officer', 'Bearer officer.casework', undefined],
    ['GET', '/v1/review-tasks/7E1A8F1C-0000-4000-8000-000000000001/context?accessProfile=permit-officer', 'Bearer officer.casework', undefined],
    ['POST', '/v1/review-tasks/7e1a8f1c-0000-4000-8000-000000000001/claim?accessProfile=permit-officer', 'Bearer officer.casework', undefined],
  ])
})

test('a gateway holds at most 16 live passes, and answers busy above that until one is released', async t => {
  const passes = []
  const run = await functionRun(t, {
    handlers: {
      keep: request => {
        passes.push(request.headers.get(functionCallHeaders.pass))
        return new Response(null, { status: 204 })
      },
    },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: { keep: ['permits'] },
  })
  for (let index = 0; index < 16; index += 1) assert.equal((await run.page('/api/functions/keep')).status, 204)
  const busy = await run.page('/api/functions/keep')
  assert.deepEqual([busy.status, busy.headers.get('retry-after'), busy.headers.get('registry-session-answer'), await busy.json()], [
    503, '1', '1',
    { type: 'https://id.registrystack.org/problems/registry-platform/session/busy', title: 'Busy', status: 503, code: 'session.busy' },
  ])
  assert.equal(passes.length, 16)
  assert.equal((await run.release(passes[0])).status, 204)
  assert.equal((await run.page('/api/functions/keep')).status, 204)
})

test('the page invoker calls a function through the gateway, and tries a busy call once more under its key', async t => {
  const passes = []
  const keys = []
  const run = await functionRun(t, {
    handlers: {
      keep: request => {
        passes.push(request.headers.get(functionCallHeaders.pass))
        keys.push(request.headers.get('idempotency-key'))
        return Response.json({ caller: callerOf(request.headers.get(functionCallHeaders.caller)).kind })
      },
    },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: { keep: ['permits'] },
  })
  const { origin } = run.gateway
  globalThis.location = { origin }
  t.after(() => { delete globalThis.location })
  // The browser adds the page's origin to a write, as the gateway requires.
  const sent = []
  const functions = createFunctionInvoker({ keep: '/api/functions/keep' }, {
    fetch: async (url, init) => {
      const answer = await fetch(url, { ...init, headers: { ...Object.fromEntries(new Headers(init.headers)), origin } })
      sent.push([answer.status, new Headers(init.headers).get('idempotency-key')])
      return answer
    },
  })
  for (let index = 0; index < 16; index += 1) {
    assert.deepEqual((await functions.invoke('keep', { body: { index } })).data, { caller: 'person' })
  }
  assert.equal(new Set(keys).size, 16)
  // The gateway holds 16 live passes, so it answers the next call busy. One pass is released
  // during the wait, and the call lands on its one retry under the key it was first sent with.
  sent.length = 0
  const released = delay(200).then(() => run.release(passes[0]))
  const answer = await functions.invoke('keep', { body: {} })
  assert.equal((await released).status, 204)
  assert.deepEqual(answer.data, { caller: 'person' })
  assert.deepEqual(sent.map(([status]) => status), [503, 200])
  assert.equal(sent[1][1], sent[0][1])
  assert.equal(keys.at(-1), sent[0][1])
  assert.equal(answer.idempotencyKey, sent[0][1])
})

test('a Coordinator call to the function host carries no pass and names its own caller and time left', async t => {
  const seen = []
  const host = await startFunctionHost(new Map([['publish', request => {
    seen.push(Object.fromEntries(request.headers))
    return new Response(null, { status: 204 })
  }]]), {
    authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(['publish']), machineFunctions: new Set(['publish']), log: () => {},
  })
  t.after(() => host.close())
  const forged = Object.fromEntries([...Object.values(functionCallHeaders), 'Registry-Call-Round'].map(name => [name, 'forged']))
  const answer = await fetch(host.origin + '/functions/publish/sub', {
    method: 'DELETE', headers: { ...forged, authorization: 'Bearer ' + hostKey },
  })
  assert.equal(answer.status, 204)
  const [headers] = seen
  assert.equal(headers.authorization, undefined)
  assert.deepEqual(Object.keys(headers).filter(name => name.startsWith('registry-')).sort(),
    [functionCallHeaders.caller, functionCallHeaders.id, functionCallHeaders.timeout].sort())
  assert.deepEqual(callerOf(headers[functionCallHeaders.caller]), { kind: 'service', via: 'coordinator', role: null, clientId: 'coordinator' })
  assert.match(headers[functionCallHeaders.id], callIdShape)
  assert.match(headers.traceparent, new RegExp('^00-' + headers[functionCallHeaders.id] + '-[0-9a-f]{16}-01$', 'u'))
  assert.equal(headers[functionCallHeaders.timeout], '10000')
})

test('the function host compares its key by fixed-size digests, whatever length is presented', t => {
  const compared = []
  const original = crypto.timingSafeEqual
  crypto.timingSafeEqual = (given, expected) => {
    compared.push([given.length, expected.length])
    return original(given, expected)
  }
  syncBuiltinESMExports()
  t.after(() => {
    crypto.timingSafeEqual = original
    syncBuiltinESMExports()
  })
  const authorize = functionHostAuthorizer(hostKey)
  const request = headers => new Request('http://127.0.0.1/functions/publish', { headers })
  assert.equal(authorize(request({ authorization: 'Bearer ' + hostKey })), 'coordinator')
  assert.equal(authorize(request({ authorization: 'Bearer short' })), false)
  assert.equal(authorize(request({ authorization: 'Bearer ' + hostKey + '-longer' })), false)
  assert.equal(authorize(request({})), false)
  assert.equal(authorize(request({ 'x-registry-preview-function': hostKey })), 'gateway')
  assert.equal(authorize(request({ 'x-registry-preview-function': 'short' })), false)
  assert.deepEqual(compared, Array.from({ length: 6 }, () => [32, 32]))
})

test('the function host answers a handler that fails or runs past its deadline, naming the function and call in its log', async t => {
  const logs = []
  const host = await startFunctionHost(new Map([
    ['broken', () => { throw new Error('synthetic failure') }],
    ['slow', () => delay(300).then(() => new Response('late'))],
    ['patient', () => delay(300).then(() => new Response('in time'))],
  ]), {
    authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), machineFunctions: new Set(['broken', 'slow', 'patient']),
    functionTimeouts: { slow: 100 }, log: message => logs.push(message),
  })
  t.after(() => host.close())
  const call = name => fetch(host.origin + '/functions/' + name, { method: 'POST', headers: { authorization: 'Bearer ' + hostKey } })
  assert.equal((await call('broken')).status, 500)
  assert.equal((await call('slow')).status, 504)
  // Each function has its own timeout, and one without a declared timeout has the default.
  assert.equal(await (await call('patient')).text(), 'in time')
  assert.equal(logs.length, 2)
  assert.match(logs[0], /^Function broken call [0-9a-f]{32} failed\.$/u)
  assert.match(logs[1], /^Function slow call [0-9a-f]{32} did not answer in time\.$/u)
})

test('a page function admits only the actors the plan names for it, and refuses others before minting a pass', async t => {
  const breg = await product(t)
  for (const [functionActors, status] of [[{ who: ['applicant'] }, 403], [{ who: [] }, 403], [{ who: ['officer'] }, 204], [undefined, 204]]) {
    const passes = createCallPasses()
    const minted = []
    let handled = 0
    const { page } = await functionRun(t, {
      handlers: { who: () => { handled++; return new Response(null, { status: 204 }) } },
      products: officerProducts(breg.origin, 'http://127.0.0.1:9'),
      functionProducts: { who: ['permits'] },
      functionActors,
      passes: { ...passes, mint: call => { minted.push(call.functionName); return passes.mint(call) } },
    })
    const answer = await page('/api/functions/who')
    assert.equal(answer.status, status, JSON.stringify(functionActors))
    const admitted = status === 204
    assert.deepEqual([handled, minted], admitted ? [1, ['who']] : [0, []])
    if (!admitted) {
      assert.equal(answer.headers.get('content-type'), 'application/problem+json')
      assert.equal((await answer.json()).code, 'session.refused')
    }
  }
})

test('the gateway and the host refuse a function timeout they would not run at', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-timeout-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const host = functionTimeouts => startFunctionHost(new Map([['who', () => new Response(null)]]), {
    authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), machineFunctions: new Set(), functionTimeouts,
  })
  const gateway = functionTimeouts => startPreviewGateway({
    origin: null, port: 0, application: 'http://127.0.0.1:9', functionKey: hostKey, publicDirectory: root,
    preview: { page: '/', functions: ['who'], actors: { officer: {} } }, actor: 'officer',
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'), functionTimeouts, person: officer,
  })
  for (const functionTimeouts of [{ who: 0 }, { who: 1.5 }, { who: '300' }, { who: 900_001 }, []]) {
    const message = /Expected each function's timeout as whole milliseconds up to 900 seconds\./u
    await assert.rejects(host(functionTimeouts), message, JSON.stringify(functionTimeouts))
    await assert.rejects(gateway(functionTimeouts), message, JSON.stringify(functionTimeouts))
  }
  // A page caller waits at most 60 seconds, so only the host runs a function for longer.
  await assert.rejects(gateway({ who: 60_001 }), /Expected each page function's timeout as whole milliseconds up to 60 seconds\./u)
  await (await host({ who: 900_000 })).close()
  await (await gateway({ who: 60_000, publish: 900_000 })).close()
})

test('the gateway transport allows the longest function budget and keeps a tighter header deadline', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-transport-timeout-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const configurations = []
  const listenServer = http.Server.prototype.listen
  t.mock.method(http.Server.prototype, 'listen', function (...args) {
    configurations.push([this.requestTimeout, this.timeout, this.headersTimeout])
    return listenServer.apply(this, args)
  })
  for (const functionTimeouts of [undefined, { page: 60_000 }, { page: 60_000, workflow: 900_000 }]) {
    const gateway = await startPreviewGateway({
      port: 0, application: 'http://127.0.0.1:9', publicDirectory: root, person: officer,
      preview: { page: '/', functions: ['page'], coordinatorFunctions: ['workflow'], actors: { officer: {} } },
      actor: 'officer',
      products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'), functionTimeouts,
    })
    await gateway.close()
  }
  assert.deepEqual(configurations, [
    [15_000, 15_000, 15_000],
    [65_000, 65_000, 15_000],
    [905_000, 905_000, 15_000],
  ])
})

test('an actor without a credential for a declared product is refused that product, and still served the function', async t => {
  const casework = await product(t)
  const statuses = []
  const run = await functionRun(t, {
    handlers: {
      both: async request => {
        const pass = request.headers.get(functionCallHeaders.pass)
        for (const path of [permitsPath, '/products/casework/v1/review-results']) {
          statuses.push((await run.internalCall(pass, path)).status)
        }
        return new Response(null, { status: 204 })
      },
    },
    // This officer holds a Casework credential and no BReg one.
    products: { casework: officerProducts('http://127.0.0.1:9', casework.origin).casework },
    functionProducts: { both: ['permits', 'casework'] },
  })
  assert.equal((await run.page('/api/functions/both')).status, 204)
  assert.deepEqual(statuses, [403, 200])
  assert.equal(casework.seen.length, 1)
  assert.ok(run.logs.some(line => /^Function both call [0-9a-f]{32}: a call to permits was refused\.$/u.test(line)), run.logs.join('\n'))
})

test('the pass store forgets a pass at its end or its deadline, and bounds the live passes of each owner', () => {
  const passes = createCallPasses({ limit: 2 })
  const forward = () => {}
  const mint = (owner, callId, deadline = performance.now() + 60_000) =>
    passes.mint({ owner, functionName: 'probe', callId, products: ['permits'], deadline, forward })
  const live = mint('officer', 'call-1')
  const expired = mint('officer', 'call-2', performance.now() - 1)
  assert.match(live, passShape)
  assert.notEqual(live, expired)
  assert.equal(passes.find(live).callId, 'call-1')
  assert.ok(passes.find(live).products.has('permits'))
  assert.equal(passes.find(expired), undefined)
  assert.equal(passes.find('x'.repeat(43)), undefined)
  // An expired pass holds no place. A full owner gets none until one ends.
  const second = mint('officer', 'call-3')
  assert.ok(second)
  assert.equal(mint('officer', 'call-4'), undefined)
  assert.ok(mint('applicant', 'call-5'))
  passes.end(live)
  assert.equal(passes.find(live), undefined)
  assert.ok(mint('officer', 'call-6'))
})
