// A service's own functions run unchanged on the reference host, through the
// defineFunction binding each compiled function exports, as under rstack dev. The tests play
// Session: each page call gets a pass and the platform headers Session's check sets, and the
// functions door admits the pass for the function's declared products only.
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { bundleDigest, startHost } from '../host.mjs'
import { clientPackage, permitReviewBundle, startSession, stubBreg } from './service-bundle.mjs'

const skip = !clientPackage && 'Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.'
const hostKey = 'synthetic-function-host-key-0123456789abcdef'
// The bearer a page's own request may carry. Session's door never hands it on.
const person = 'Bearer synthetic.person.token'
// The actor's own BReg credential, which Session's door swaps a live pass for.
const credential = 'Bearer synthetic.actor.credential'
const signedIn = { subject: 'synthetic-applicant', issuer: 'https://identity.example.test', signInKind: 'applicant' }
const publicOrigin = 'https://apply.example.test'
const application = { applicationId: 'application-1', revisionId: 'revision-1', activity: 'Night roadworks', site: 'Harbour road' }
const callIdShape = /^[0-9a-f]{32}$/u

let scratch
let service
let breg
let session
let host
let keyFile
const outcomes = []

before(async () => {
  if (skip) return
  scratch = await mkdtemp(join(tmpdir(), 'reference-functions-'))
  service = await permitReviewBundle(scratch)
  breg = await stubBreg()
  session = await startSession({ manifest: service.manifest, breg: breg.origin, credential, person: signedIn })
  keyFile = join(scratch, 'function-host-key')
  await writeFile(keyFile, hostKey + '\n', { mode: 0o600 })
  host = await startHost(service.bundle, await bundleDigest(service.bundle), {
    functionsPort: 0, pagesPort: 0, coordinatorPort: 0, hostKeyFile: keyFile, publicOrigin, productsUrl: session.productsUrl,
    report: outcome => outcomes.push(outcome),
  })
})

after(async () => {
  await host?.close()
  await session?.close()
  await breg?.close()
  if (scratch) await rm(scratch, { recursive: true })
})

const path = name => '/api/functions/' + name

// A page call as Session's check sends it to the page listener.
function page(name, { headers = {}, body = application, signal } = {}) {
  return session.call(host.functionsOrigin + path(name), name, {
    headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body), signal,
  })
}

function coordinator(name, { authorization, body = application } = {}) {
  const headers = { 'content-type': 'application/json' }
  if (authorization) headers.authorization = authorization
  return fetch(host.coordinatorOrigin + path(name), { method: 'POST', headers, body: JSON.stringify(body) })
}

test('a page calls assess-permit through Session\'s check', { skip }, async () => {
  const response = await page('assess-permit')
  assert.equal(response.status, 200)
  assert.match(response.headers.get('registry-call-id'), callIdShape)
  assert.deepEqual(await response.json(), { assessment: 'conditions' })
})

test('the Coordinator calls digest-application with the host key', { skip }, async () => {
  const response = await coordinator('digest-application', { authorization: 'Bearer ' + hostKey })
  assert.equal(response.status, 200)
  assert.match((await response.json()).digest, /^sha256:[0-9a-f]{64}$/u)
})

// Which functions a page may call is Session's check to decide: it never gives a pass for a
// Coordinator-only function. The page listener trusts that check, so a call that reaches it
// runs whichever function of the bundle it names.
test('the page listener leaves the page caller check to Session', { skip }, async () => {
  const response = await page('digest-application')
  assert.equal(response.status, 200)
  assert.match((await response.json()).digest, /^sha256:[0-9a-f]{64}$/u)
})

test('the Coordinator listener admits only the host key, and leaves which functions a Coordinator may call to Session', { skip }, async () => {
  for (const authorization of [undefined, person, 'Bearer ' + hostKey + 'x', 'Basic ' + hostKey]) {
    const response = await coordinator('digest-application', { authorization })
    assert.equal(response.status, 401, String(authorization))
  }
  assert.equal((await coordinator('unknown', { authorization: 'Bearer ' + hostKey })).status, 404)
  // The callers a function declares are checked by Session's machine door. Until Coordinator
  // calls through it, this listener serves every function in the bundle, page functions included.
  assert.equal((await coordinator('assess-permit', { authorization: 'Bearer ' + hostKey })).status, 200)
})

test('a page call reaches BReg through the functions door with its pass, and a Coordinator call reaches no product', { skip }, async t => {
  const logged = t.mock.method(console, 'log', () => {})
  const before = breg.calls.length
  const response = await page('list-records', { headers: { authorization: person, cookie: 'session=browser' } })
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { count: 0 })
  // BReg sees the actor's own credential and profile, which the door swapped the pass for:
  // never the pass, nor the person's token the page's own request carried.
  assert.deepEqual(breg.calls.slice(before), [['GET', '/v1/records/licences', 'licence-officer', credential]])
  assert.deepEqual(session.refusals, [])

  // A Coordinator call carries no pass, so the function's client for permits has no one to act
  // as, and the function fails before it sends anything.
  const machine = await coordinator('list-records', { authorization: 'Bearer ' + hostKey })
  assert.equal(machine.status, 500)
  const problem = await machine.json()
  assert.deepEqual([problem.code, problem.detail], ['function.failed', 'The function failed.'])
  assert.equal(breg.calls.length, before + 1)
  const lines = logged.mock.calls.map(call => JSON.parse(call.arguments[0]))
  assert.deepEqual(lines.filter(line => line.level === 'error').map(line => [line.function, line.message]), [
    ['list-records', 'The function failed: A coordinator call has no person for asCaller to act as.'],
  ])
})

test('each call logs one outcome naming the function, its status and the caller kind', { skip }, async () => {
  outcomes.length = 0
  await page('assess-permit')
  await coordinator('digest-application', { authorization: 'Bearer ' + hostKey })
  await page('digest-application')
  await page('unknown')
  assert.deepEqual(outcomes, [
    { function: 'assess-permit', caller: 'page', status: 200 },
    { function: 'digest-application', caller: 'coordinator', status: 200 },
    { function: 'digest-application', caller: 'page', status: 200 },
    { function: null, caller: 'page', status: 404 },
  ])
})

// The binding owns a call's deadline: the host sets no timer of its own. slow-answer and
// endless-answer each have a 1-second timeout in the plan, so Session's check gives them 1000
// ms.
test('a handler that answers past its deadline gets 504 function.timeout in about its timeout, and the host keeps serving', { skip }, async t => {
  const logged = t.mock.method(console, 'log', () => {})
  const started = performance.now()
  const response = await page('slow-answer', { body: {} })
  const elapsed = performance.now() - started
  assert.equal(response.status, 504)
  const id = response.headers.get('registry-call-id')
  assert.match(id, callIdShape)
  const problem = await response.json()
  assert.deepEqual([problem.code, problem.traceId, problem.outcomeUnknown], ['function.timeout', id, true])
  assert.ok(elapsed >= 950 && elapsed < 1_400, String(elapsed))
  assert.equal((await page('assess-permit')).status, 200)
  const lines = logged.mock.calls.map(call => JSON.parse(call.arguments[0]))
  assert.deepEqual(lines.map(line => [line.function, line.callId, line.level, line.message]),
    [['slow-answer', id, 'error', 'The function did not answer by the call\'s deadline.']])
})

// The binding cuts an answer body that has not ended by the call's deadline, so the host's read
// of it fails there, and the call answers 504 function.timeout in about its timeout.
test('a handler whose answer body never ends is cut at its deadline', { skip }, async t => {
  const logged = t.mock.method(console, 'log', () => {})
  const started = performance.now()
  let response
  try {
    response = await page('endless-answer', { body: {}, signal: AbortSignal.timeout(3_000) })
  } finally {
    globalThis.referenceEndAnswer?.()
  }
  const elapsed = performance.now() - started
  const id = response.headers.get('registry-call-id')
  const problem = await response.json()
  assert.deepEqual([response.status, problem.code, problem.traceId], [504, 'function.timeout', id])
  assert.ok(elapsed >= 950 && elapsed < 1_400, String(elapsed))
  assert.equal((await page('assess-permit')).status, 200)
  const lines = logged.mock.calls.map(call => JSON.parse(call.arguments[0]))
  assert.deepEqual(lines.map(line => [line.function, line.callId, line.level, line.message]),
    [['endless-answer', id, 'error', 'The function\'s answer did not end by the call\'s deadline.']])
})

test('the reference host returns 413 function.body-too-large past the manifest bodyBytes', { skip }, async () => {
  const { bodyBytes } = service.manifest.functions.find(item => item.id === 'list-records')
  const before = breg.calls.length
  const body = { pad: 'x'.repeat(bodyBytes - JSON.stringify({ pad: '' }).length) }
  assert.equal((await page('list-records', { body })).status, 200)
  const response = await page('list-records', { body: { pad: body.pad.replace('x', 'é') } })
  const callId = response.headers.get('registry-call-id')
  assert.match(callId, callIdShape)
  assert.equal(response.status, 413)
  assert.deepEqual(await response.json(), {
    type: 'https://id.registrystack.org/problems/registry-platform/function/body-too-large',
    title: 'Function body too large',
    status: 413,
    code: 'function.body-too-large',
    detail: 'The request body exceeds the function limit.',
    traceId: callId,
    outcomeUnknown: false,
  })
  assert.equal(breg.calls.length, before + 1)
})
