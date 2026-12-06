// A service's own functions run unchanged on the reference host, through the
// defineFunction binding each compiled function exports, as under rstack dev. The tests play
// Session: each page call gets a pass and the platform headers Session's check sets, and the
// functions door admits the pass for the function's declared products only.
import assert from 'node:assert/strict'
import { cp, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { bundleDigest, startHost } from '../host.mjs'
import { clientPackage, permitReviewBundle, startSession, stubBreg } from './service-bundle.mjs'

const skip = !clientPackage && 'Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.'
const coordinatorCaller = { kind: 'service', via: 'coordinator', role: null, clientId: 'test-coordinator' }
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
const outcomes = []

before(async () => {
  if (skip) return
  scratch = await mkdtemp(join(tmpdir(), 'reference-functions-'))
  service = await permitReviewBundle(scratch)
  breg = await stubBreg()
  session = await startSession({ manifest: service.manifest, breg: breg.origin, credential, person: signedIn })
  host = await startHost(service.bundle, await bundleDigest(service.bundle), {
    functionsPort: 0, pagesPort: 0, publicOrigin, productsUrl: session.productsUrl,
    report: outcome => outcomes.push(outcome),
  })
})

after(async () => {
  await host?.close()
  await session?.close()
  await breg?.close()
  if (scratch) await rm(scratch, { recursive: true })
})

test('the compiled binding receives its connections and never sees the mounted connection credential as a secret', { skip }, async t => {
  const root = await mkdtemp(join(tmpdir(), 'reference-compiled-connections-'))
  t.after(() => rm(root, { recursive: true }))
  const bundle = join(root, 'bundle')
  const connectionsDir = join(root, 'connections')
  const secretsDir = join(root, 'secrets')
  await mkdir(join(bundle, 'functions'), { recursive: true })
  await mkdir(join(bundle, 'web'))
  await mkdir(connectionsDir)
  await mkdir(secretsDir)
  const declared = { name: 'ledger', kind: 'postgres' }
  const functions = {
    listed: { page: true, products: {}, secrets: [], connections: [declared] },
    unlisted: { page: true, products: {}, secrets: [], connections: [] },
  }
  // Compile the generated binding beside each function just as the preview bundles do.
  const { generatePreviewFunctionBinding } = await import(pathToFileURL(join(clientPackage, 'generate-service.ts')).href)
  const { build } = createRequire(join(clientPackage, 'package.json'))('esbuild')
  const binding = generatePreviewFunctionBinding({ registers: {}, functions })
  for (const name of Object.keys(functions)) {
    await build({
      stdin: {
        contents: binding + `\nexport default defineFunction(${JSON.stringify(name)}, (_request, ctx) =>
          Response.json({ secrets: Object.keys(ctx.secrets), connections: Object.keys(ctx.connections) }))`,
        loader: 'ts', resolveDir: clientPackage,
      },
      bundle: true, platform: 'node', target: 'node24', format: 'esm',
      outfile: join(bundle, 'functions', name + '.mjs'),
    })
  }
  const manifest = {
    declarationDigest: 'e'.repeat(64), serviceId: 'reference-connections',
    preview: { page: '/' }, staticOutput: 'web',
    connections: { ledger: { kind: 'postgres' } },
    functions: Object.entries(functions).map(([id, { secrets, connections }]) => ({
      id, secrets, connections, entry: 'functions/' + id + '.mjs', timeoutSeconds: 5, bodyBytes: 1024,
      concurrency: { perCaller: 1, total: 2 },
    })),
    functionProducts: { listed: [], unlisted: [] },
  }
  await writeFile(join(bundle, 'manifest.json'), JSON.stringify(manifest))
  await writeFile(join(bundle, 'web/index.html'), 'connections fixture')
  await writeFile(join(connectionsDir, 'ledger.json'),
    JSON.stringify({ kind: 'postgres', host: 'connection-ledger', port: 15432, database: 'ledger' }))
  await writeFile(join(secretsDir, 'connection-ledger'),
    JSON.stringify({ user: 'fixture-user', password: 'fixture-password' }), { mode: 0o600 })

  const door = await startSession({ manifest, person: signedIn })
  t.after(door.close)
  const reference = await startHost(bundle, await bundleDigest(bundle), {
    functionsPort: 0, pagesPort: 0, publicOrigin, productsUrl: door.productsUrl, connectionsDir, secretsDir,
    report: () => {},
  })
  t.after(reference.close)
  for (const [name, expected] of [['listed', ['ledger']], ['unlisted', []]]) {
    const response = await door.call(reference.functionsOrigin + '/api/functions/' + name, name)
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { secrets: [], connections: expected })
  }
})

const path = name => '/api/functions/' + name

// A page call as Session's check sends it to the page listener.
function page(name, { headers = {}, body = application, signal } = {}) {
  return session.call(host.functionsOrigin + path(name), name, {
    headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body), signal,
  })
}

function coordinator(name, body = application, { signal } = {}) {
  return session.call(host.functionsOrigin + path(name), name, {
    headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), caller: coordinatorCaller, signal,
  })
}

test('a page calls assess-permit through Session\'s check', { skip }, async () => {
  const response = await page('assess-permit')
  assert.equal(response.status, 200)
  assert.match(response.headers.get('registry-call-id'), callIdShape)
  assert.deepEqual(await response.json(), { assessment: 'conditions' })
})

test('the Coordinator calls digest-application through Session’s check', { skip }, async () => {
  const response = await coordinator('digest-application')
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

test('a page call reaches BReg through the functions door with its pass, and a Coordinator call reaches no product', { skip }, async t => {
  const logged = t.mock.method(console, 'error', () => {})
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
  const machine = await coordinator('list-records')
  assert.equal(machine.status, 500)
  const problem = await machine.json()
  assert.deepEqual([problem.code, problem.detail, problem.outcomeUnknown],
    ['function.failed', 'The function failed.', false])
  assert.equal(breg.calls.length, before + 1)
  const lines = logged.mock.calls.map(call => JSON.parse(call.arguments[0]))
  assert.deepEqual(lines.filter(line => line.level === 'error').map(line => [line.function, line.message]), [
    ['list-records', 'The function failed.'],
  ])
})

test('each call logs one outcome naming the function, its status and the caller kind', { skip }, async () => {
  outcomes.length = 0
  await page('assess-permit')
  await coordinator('digest-application')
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
  const logged = t.mock.method(console, 'error', () => {})
  const started = performance.now()
  const response = await page('slow-answer', { body: {} })
  const elapsed = performance.now() - started
  assert.equal(response.status, 504)
  const id = response.headers.get('registry-call-id')
  assert.match(id, callIdShape)
  const problem = await response.json()
  assert.deepEqual([problem.code, problem.traceId, problem.outcomeUnknown], ['function.timeout', id, false])
  assert.ok(elapsed >= 950 && elapsed < 1_400, String(elapsed))
  assert.equal((await page('assess-permit')).status, 200)
  const lines = logged.mock.calls.map(call => JSON.parse(call.arguments[0]))
  assert.deepEqual(lines.map(line => [line.function, line.callId, line.level, line.message]),
    [['slow-answer', id, 'error', 'The function did not answer by the call\'s deadline.']])
})

// The binding cuts an answer body that has not ended by the call's deadline, so the host's read
// of it fails there. Both callers get the timeout problem in about its deadline.
test('a handler whose answer body never ends is cut at its deadline', { skip }, async t => {
  const calls = [
    ['page', signal => page('endless-answer', { body: {}, signal }), 504, null],
    ['Coordinator', signal => coordinator('endless-answer', {}, { signal }), 503, '1'],
  ]
  for (const [caller, send, status, retryAfter] of calls) {
    await t.test(caller, async t => {
      const logged = t.mock.method(console, 'error', () => {})
      const started = performance.now()
      let response
      try {
        response = await send(AbortSignal.timeout(3_000))
      } finally {
        globalThis.referenceEndAnswer?.()
      }
      const elapsed = performance.now() - started
      const id = response.headers.get('registry-call-id')
      const problem = await response.json()
      assert.match(id, callIdShape)
      assert.deepEqual([response.status, problem.status, problem.code, problem.traceId, problem.outcomeUnknown],
        [status, status, 'function.timeout', id, true])
      assert.equal(response.headers.get('retry-after'), retryAfter)
      assert.ok(elapsed >= 950 && elapsed < 1_400, String(elapsed))
      const lines = logged.mock.calls.map(call => JSON.parse(call.arguments[0]))
      assert.deepEqual(lines.map(line => [line.function, line.callId, line.level, line.message]),
        [['endless-answer', id, 'error', "The function's answer did not end by the call's deadline."]])
    })
  }
  assert.equal((await page('assess-permit')).status, 200)
})

test('the deployed host charges a slow upload to the function deadline before invoking the handler', { skip }, async t => {
  let finished = false
  let finish
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(Buffer.from('{'))
      finish = setTimeout(() => {
        finished = true
        controller.enqueue(Buffer.from('}'))
        controller.close()
      }, 1_500)
    },
    cancel() { clearTimeout(finish) },
  })
  t.after(() => {
    clearTimeout(finish)
    globalThis.referenceEndAnswer?.()
  })
  const response = await session.call(host.functionsOrigin + path('endless-answer'), 'endless-answer', {
    body, signal: AbortSignal.timeout(4_000),
  })
  const problem = await response.json()
  assert.equal(response.status, 504)
  assert.match(response.headers.get('registry-call-id'), callIdShape)
  assert.deepEqual([problem.code, problem.traceId, problem.outcomeUnknown, finished, globalThis.referenceEndAnswer], [
    'function.timeout', response.headers.get('registry-call-id'), false, false, undefined,
  ])
  assert.equal((await page('assess-permit')).status, 200)
})

test('a call declined by the host gives back its Session pass slot while the admitted call stays live', { skip }, async () => {
  const bundle = await mkdtemp(join(scratch, 'release-declined-'))
  await cp(service.bundle, bundle, { recursive: true })
  const manifest = structuredClone(service.manifest)
  const name = 'endless-answer'
  Object.assign(manifest.functions.find(item => item.id === name), {
    timeoutSeconds: 10, concurrency: { perCaller: 1, total: 2 },
  })
  await writeFile(join(bundle, 'manifest.json'), JSON.stringify(manifest))
  const { createCallPasses } = await import(pathToFileURL(join(clientPackage, 'preview', 'call-pass.mjs')).href)
  const passes = createCallPasses({ limit: 2 })
  const minted = []
  const admission = await startSession({
    manifest, breg: breg.origin, credential, person: signedIn,
    passes: { ...passes, mint(entry) {
      const pass = passes.mint(entry)
      if (pass) minted.push(pass)
      return pass
    } },
  })
  const limited = await startHost(bundle, await bundleDigest(bundle), {
    functionsPort: 0, pagesPort: 0, publicOrigin, productsUrl: admission.productsUrl, report: () => {},
  })
  const send = () => admission.call(limited.functionsOrigin + path(name), name, { body: '{}' })
  const held = send()
  async function until(condition) {
    const end = performance.now() + 2_000
    while (!condition() && performance.now() < end) await delay(10)
    return Boolean(condition())
  }
  try {
    assert.equal(await until(() => globalThis.referenceEndAnswer), true, 'the admitted handler has started')
    const refused = await send()
    assert.equal(refused.status, 503)
    assert.equal((await refused.json()).code, 'function.not-started')
    assert.equal(minted.length, 2)
    assert.equal(await until(() => !passes.find(minted[1])), true, 'the declined call must release its Session slot')
    assert.equal(Boolean(passes.find(minted[0])), true, 'the admitted call must keep its Session slot')
    const admittedAgain = await send()
    assert.equal(admittedAgain.status, 503)
    await admittedAgain.body?.cancel()
    assert.equal(minted.length, 3, 'Session must admit another call without waiting for the active one')
  } finally {
    globalThis.referenceEndAnswer?.()
    for (const pass of minted) admission.passes.end(pass)
    await (await held).text()
    await limited.close()
    await admission.close()
  }
})

test('a body past the manifest limit is 413 function.body-too-large before a page or Coordinator handler runs', { skip }, async () => {
  const { bodyBytes } = service.manifest.functions.find(item => item.id === 'list-records')
  const before = breg.calls.length
  const body = { pad: 'x'.repeat(bodyBytes - JSON.stringify({ pad: '' }).length) }
  assert.equal((await page('list-records', { body })).status, 200)
  const oversized = { pad: body.pad.replace('x', 'é') }
  for (const response of [await page('list-records', { body: oversized }), await coordinator('list-records', oversized)]) {
    const callId = response.headers.get('registry-call-id')
    assert.match(callId, callIdShape)
    assert.equal(response.status, 413)
    assert.equal(response.headers.get('content-type'), 'application/problem+json')
    assert.deepEqual(await response.json(), {
      type: 'https://id.registrystack.org/problems/registry-platform/function/body-too-large',
      title: 'Function body too large',
      status: 413,
      code: 'function.body-too-large',
      detail: 'The request body exceeds the function limit.',
      traceId: callId,
      outcomeUnknown: false,
    })
  }
  assert.equal(breg.calls.length, before + 1)
})
