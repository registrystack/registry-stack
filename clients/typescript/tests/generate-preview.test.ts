import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const fixture = fileURLToPath(new URL('./fixtures/breg-list.openapi.json', import.meta.url))
const { name, version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { name: string; version: string }
const tsc = join(root, 'node_modules/typescript/bin/tsc')

// A project directory with the client package installed and a stand-in bregctl that
// answers with the given OpenAPI contract.
function previewProject(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'registry-preview-generator-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const compiler = join(dir, 'bregctl')
  const project = join(dir, 'project')
  const generated = join(dir, 'generated')
  mkdirSync(project)
  const installed = join(dir, 'node_modules', name)
  mkdirSync(installed, { recursive: true })
  writeFileSync(join(installed, 'package.json'), readFileSync(join(root, 'package.json')))
  writeFileSync(join(dir, 'package.json'), '{"type":"module"}')
  writeFileSync(compiler, [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    'if [[ "$1" == --version ]]; then printf "bregctl %s\\n" "$BREG_TEST_VERSION"; exit; fi',
    '[[ "$1" == generate && "$2" == openapi && -d "$3" && "$4" == --output ]]',
    'mkdir -p "$5/generated"',
    'cp "$BREG_TEST_OPENAPI" "$5/generated/openapi.json"',
  ].join('\n'), { mode: 0o755 })
  const generateFrom = (contract: string, ...extra: string[]) => spawnSync(process.execPath, [join(root, 'generate-project.ts'),
    '--preview', '--register', 'licences=' + project, '--route-prefix', 'licences=/registry/licence-registry',
    '--output', join(generated, 'service.ts'), ...extra], {
    encoding: 'utf8', env: { ...process.env, RSTACK_BREGCTL_BIN: compiler, BREG_TEST_OPENAPI: contract, BREG_TEST_VERSION: version },
  })
  // Builds the installed package and compiles the generated files beside it.
  const compile = () => {
    const build = spawnSync(process.execPath, [tsc, '-p', join(root, 'tsconfig.browser.json'), '--outDir', join(installed, 'dist')],
      { encoding: 'utf8' })
    assert.equal(build.status, 0, build.stdout + build.stderr)
    const compiled = join(dir, 'compiled')
    const types = spawnSync(process.execPath, [tsc, '--strict', '--target', 'ES2023', '--module', 'NodeNext',
      '--outDir', compiled, join(generated, 'service.ts'), join(generated, 'server.ts'), join(generated, 'routes.ts')],
      { encoding: 'utf8' })
    assert.equal(types.status, 0, types.stdout + types.stderr)
    return compiled
  }
  return { generated, generateFrom, generate: (...extra: string[]) => generateFrom(fixture, ...extra), compile }
}

function runScript(script: string, ...args: string[]) {
  const run = spawnSync(process.execPath, ['--input-type=module', '-', ...args], { encoding: 'utf8', input: script })
  assert.equal(run.status, 0, run.stderr)
  assert.equal(run.stderr, '')
}

test('preview generation splits page and function bindings and keeps request credentials out of handlers', t => {
  const { generated, generateFrom, generate, compile } = previewProject(t)
  const facility = fileURLToPath(new URL('../../../products/breg/generated/facility/generated/openapi.json', import.meta.url))
  const supported = generateFrom(facility, '--author-profile', 'licences=facility-correction-author')
  assert.equal(supported.status, 0, supported.stderr)
  assert.match(readFileSync(join(generated, 'service.ts'), 'utf8'), /facility-correction-author/u)
  const refused = generateFrom(facility, '--author-profile', 'licences=facility-reader')
  assert.equal(refused.status, 1)
  assert.match(refused.stderr, /cannot start Proposals/u)
  const unnamed = generateFrom(facility)
  assert.equal(unnamed.status, 1)
  assert.match(unnamed.stderr, /has Proposals, so the service description needs authorProfiles/u)
  const duplicate = generate('--preview-function', 'renew', '--preview-function', 'renew')
  assert.equal(duplicate.status, 1)
  assert.match(duplicate.stderr, /duplicate preview function/iu)
  const unsupported = generate('--products', 'documents')
  assert.equal(unsupported.status, 1)
  assert.match(unsupported.stderr, /Preview generation requires/u)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew', '--preview-function', 'register-business')
  assert.equal(result.status, 0, result.stderr)
  const page = readFileSync(join(generated, 'service.ts'), 'utf8')
  assert.doesNotMatch(page, /server\.js|import .*node:|export function createRegistryServerClient/u)
  const server = readFileSync(join(generated, 'server.ts'), 'utf8')
  assert.doesNotMatch(server, /\/registry\/licence-registry/u)
  assert.match(server, /export const defineFunction/u)
  assert.doesNotMatch(server, /products\/casework|reviewQueue/u)
  const paths = readFileSync(join(generated, 'routes.ts'), 'utf8')
  assert.match(paths, /"renew": "\/api\/functions\/renew"/u)
  assert.match(paths, /"register-business": "\/api\/functions\/register-business"/u)

  const compiled = compile()
  runScript(`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const generated = pathToFileURL(process.argv[2] + '/')
const { functionHostAuthorizer, startFunctionHost } = await import(pathToFileURL(process.argv[3]))
globalThis.location = { origin: 'http://127.0.0.1:12345' }
const calls = []
const networkFetch = globalThis.fetch
globalThis.fetch = async (url, init) => {
  calls.push([String(url), new Headers(init.headers)])
  return Response.json({ items: [], pageInfo: { nextCursor: null } })
}
const { createRegistryClient } = await import(new URL('service.js', generated))
const { defineFunction } = await import(new URL('server.js', generated))
const callHeaders = { pass: 'registry-call-pass', id: 'registry-call-id', caller: 'registry-call-caller', principal: 'registry-call-principal' }
const hidden = ['authorization', 'cookie', 'proxy-authorization', ...Object.values(callHeaders)]
const options = { accessProfile: 'licence-holder', where: { holderId: '00000000-0000-4000-8000-000000000001' } }
await createRegistryClient().licences.list('licence', options)
assert.equal(new URL(calls[0][0]).pathname, '/registry/licence-registry/v1/records/licences')
assert.equal(calls[0][1].get('authorization'), null)
assert.equal(calls[0][1].get('registry-client'), 'page')
// The run prepares each function with its declared products on the internal listener.
const prepared = port => ({
  name: 'renew', secrets: {},
  products: [{ id: 'licence-registry', kind: 'breg', baseUrl: 'http://127.0.0.1:' + port + '/registry/licence-registry' }],
})
const product = port => 'http://127.0.0.1:' + port + '/registry/licence-registry/v1/records/licences'
const sent = from => calls.slice(from).map(([url, headers]) => {
  const target = new URL(url)
  return [target.origin + target.pathname, target.searchParams.get('accessProfile'), headers.get('authorization')]
}).sort()
const handled = new Map()
let completeAdmission
const bothAdmitted = new Promise(resolve => { completeAdmission = resolve })
const bind = defineFunction(async (request, { licences }, context) => {
  const profile = new URL(request.url).searchParams.get('profile')
  for (const header of hidden) assert.equal(request.headers.get(header), null, header + ' reached the handler')
  assert.equal(request.method, 'POST')
  assert.equal(request.headers.get('content-type'), 'application/json')
  assert.deepEqual(await request.json(), { profile })
  assert.deepEqual([context.name, context.caller, context.callId], ['renew', 'page', 'call-' + profile])
  handled.set(profile, request.signal)
  if (handled.size === 2) completeAdmission()
  await bothAdmitted
  await licences.list('licence', profile === 'licence-holder' ? options : { accessProfile: 'licence-officer' })
  return new Response(null, { status: 204 })
})
assert.throws(() => bind({ ...prepared(54321), products: [{ id: 'licences', kind: 'breg', baseUrl: 'http://127.0.0.1:54321/registry/licences' }] }),
  /serves the BReg product licence-registry/)
assert.throws(() => bind({ ...prepared(54321), products: [{ id: 'review', kind: 'casework', baseUrl: 'http://127.0.0.1:54321/registry/review' }] }),
  /has no casework client/)
const handler = bind(prepared(54321))
const request = (profile, call, signal) => {
  const headers = { 'content-type': 'application/json', cookie: 'session=browser', 'proxy-authorization': 'Basic cHJveHk6cHJveHk=',
    authorization: 'Bearer browser-token' }
  for (const [key, value] of Object.entries(call)) headers[callHeaders[key]] = value
  return new Request('http://127.0.0.1:6789/?profile=' + profile, { headers, method: 'POST', body: JSON.stringify({ profile }), signal })
}
// Without a pass, a caller kind and a call ID there is no caller.
for (const call of [
  { id: 'call-1', caller: 'page' }, { pass: 'a,b', id: 'call-1', caller: 'page' }, { pass: 'synthetic-pass', id: 'call-1' },
  { pass: 'synthetic-pass', caller: 'page' }, { pass: 'synthetic-pass', id: 'call-1', caller: 'robot' },
]) {
  const answer = await handler(request('licence-holder', call))
  assert.equal(answer.status, 401, JSON.stringify(call))
  assert.deepEqual(await answer.json(), { message: 'Sign in to continue.' })
}
assert.equal(calls.length, 1)
const holder = new AbortController()
const officer = new AbortController()
const holderRequest = request('licence-holder', { pass: 'pass-holder', id: 'call-licence-holder', caller: 'page' }, holder.signal)
const officerRequest = request('licence-officer', { pass: 'pass-officer', id: 'call-licence-officer', caller: 'page' }, officer.signal)
await Promise.all([handler(holderRequest), handler(officerRequest)])
assert.ok(holderRequest.headers.has(callHeaders.pass) && officerRequest.headers.has(callHeaders.pass))
holder.abort()
assert.ok(handled.get('licence-holder').aborted)
assert.ok(!handled.get('licence-officer').aborted)
// Each product call carries that call's pass, never the browser's credential.
assert.deepEqual(sent(1), [
  [product(54321), 'licence-holder', 'Bearer pass-holder'],
  [product(54321), 'licence-officer', 'Bearer pass-officer'],
])

// The same binding behind the real private function host, as a preview runs it.
const hostKey = 'synthetic-run-function-host-key-0123456789'
const hostLogs = []
const hosted = []
let hostedAdmission
const bothHosted = new Promise(resolve => { hostedAdmission = resolve })
const hostedHandler = defineFunction(async (request, { licences }) => {
  const profile = new URL(request.url).searchParams.get('profile')
  hosted.push([profile, request.method, hidden.filter(header => request.headers.has(header)), request.runtime,
    request.headers.get('content-type'), request.headers.get('idempotency-key'), await request.json()])
  if (hosted.length === 2) hostedAdmission()
  await bothHosted
  await licences.list('licence', profile === 'licence-holder' ? options : { accessProfile: 'licence-officer' })
  return new Response(null, { status: 204 })
})(prepared(54322))
const server = await startFunctionHost(new Map([['renew', hostedHandler]]), {
  authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), log: message => hostLogs.push(message),
})
const beforeHosted = calls.length
try {
  const post = profile => networkFetch(server.origin + '/functions/renew?profile=' + profile, {
    method: 'POST', body: JSON.stringify({ profile }),
    headers: {
      'x-registry-preview-function': hostKey, [callHeaders.pass]: 'hosted-' + profile, [callHeaders.id]: 'call-' + profile,
      [callHeaders.caller]: 'page', 'content-type': 'application/json', 'idempotency-key': 'key-' + profile,
      cookie: 'session=browser', 'proxy-authorization': 'Basic cHJveHk6cHJveHk=',
    },
  })
  const statuses = await Promise.all([post('licence-holder'), post('licence-officer')])
  assert.deepEqual(statuses.map(response => response.status), [204, 204])
} finally {
  await server.close()
}
assert.deepEqual(hosted.sort(), [
  ['licence-holder', 'POST', [], undefined, 'application/json', 'key-licence-holder', { profile: 'licence-holder' }],
  ['licence-officer', 'POST', [], undefined, 'application/json', 'key-licence-officer', { profile: 'licence-officer' }],
])
assert.deepEqual(sent(beforeHosted), [
  [product(54322), 'licence-holder', 'Bearer hosted-licence-holder'],
  [product(54322), 'licence-officer', 'Bearer hosted-licence-officer'],
])

// A Coordinator call through the function host has no pass, so its clients refuse.
const observed = []
const sharedHandler = defineFunction(async (request, { licences }, context) => {
  observed.push([context.caller, hidden.filter(header => request.headers.has(header)), request.headers.get('idempotency-key')])
  const list = () => licences.list('licence', { accessProfile: 'licence-officer' })
  if (context.caller === 'coordinator') {
    await assert.rejects(list, /Coordinator.*registry authority/)
  } else {
    await list()
  }
  return new Response(null, { status: 204 })
})(prepared(54323))
const rejectRegistryCall = defineFunction(async (_request, { licences }) => {
  await licences.list('licence', { accessProfile: 'licence-officer' })
  return new Response(null, { status: 204 })
})(prepared(54323))
const sharedHost = await startFunctionHost(new Map([['renew', sharedHandler], ['deny-registry', rejectRegistryCall]]), {
  authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), log: message => hostLogs.push(message),
})
const before = calls.length
try {
  const post = headers => networkFetch(sharedHost.origin + '/functions/renew', {
    method: 'POST', body: '{}',
    headers: {
      'content-type': 'application/json', 'idempotency-key': 'frozen-key',
      cookie: 'session=browser', 'proxy-authorization': 'Basic cHJveHk6cHJveHk=',
      ...headers,
    },
  })
  const coordinator = await post({
    authorization: 'Bearer ' + hostKey, [callHeaders.caller]: 'page', [callHeaders.pass]: 'forged-pass', [callHeaders.id]: 'forged',
  })
  assert.equal(coordinator.status, 204)
  assert.equal(calls.length, before, 'Coordinator must refuse before network dispatch')
  const page = await post({
    'x-registry-preview-function': hostKey, [callHeaders.pass]: 'synthetic-page-pass', [callHeaders.id]: 'call-page',
    [callHeaders.caller]: 'page',
  })
  assert.equal(page.status, 204)
  assert.equal(calls.length, before + 1)
  assert.equal(calls[before][1].get('authorization'), 'Bearer synthetic-page-pass')
  const denied = await networkFetch(sharedHost.origin + '/functions/deny-registry', {
    method: 'POST', headers: { authorization: 'Bearer ' + hostKey },
  })
  assert.equal(denied.status, 403)
  assert.deepEqual(await denied.json(), { code: 'preview.coordinator-registry-authority-denied' })
  assert.equal(calls.length, before + 1)
} finally {
  await sharedHost.close()
}
assert.deepEqual(observed, [
  ['coordinator', [], 'frozen-key'],
  ['page', [], 'frozen-key'],
])
assert.deepEqual(hostLogs, [])

// Exercise the generated binding independently of the host's header handling.
const beforeDirect = calls.length
const refused = await rejectRegistryCall(new Request('http://127.0.0.1:54323/functions/renew', {
  method: 'POST',
  headers: { authorization: 'Bearer unexpected-page-token', [callHeaders.caller]: 'coordinator', [callHeaders.id]: 'call-direct' },
}))
assert.equal(calls.length, beforeDirect, 'an unexpected bearer must never authorize Coordinator dispatch')
assert.equal(refused.status, 403)
assert.deepEqual(await refused.json(), { code: 'preview.coordinator-registry-authority-denied' })
`, compiled, join(root, 'preview', 'host.mjs'))
})

test('a function gets a typed client per declared product, its own secrets, and review calls queued through the sender limit', t => {
  const { generated, generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--products', 'casework', '--preview-function', 'review-queue')
  assert.equal(result.status, 0, result.stderr)
  // The page entry stays on the register alone. Only the function binding gains Casework.
  assert.doesNotMatch(readFileSync(join(generated, 'service.ts'), 'utf8'), /products\/casework/u)
  assert.match(readFileSync(join(generated, 'server.ts'), 'utf8'), /products\/casework/u)
  const compiled = compile()
  runScript(`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const generated = pathToFileURL(process.argv[2] + '/')
const { defineFunction } = await import(new URL('server.js', generated))
const callHeaders = { pass: 'registry-call-pass', id: 'registry-call-id', caller: 'registry-call-caller', principal: 'registry-call-principal' }
const base = 'http://127.0.0.1:54400/registry/'
const calls = []
let reviewsInFlight = 0
let mostReviewsInFlight = 0
let sixInFlight
const sixArrived = new Promise(resolve => { sixInFlight = resolve })
let releaseReviews
const reviewsHeld = new Promise(resolve => { releaseReviews = resolve })
let busyAnswered = false
const busy = () => new Response(JSON.stringify({
  type: 'https://id.registrystack.org/problems/registry-platform/session/busy', title: 'Busy', status: 503, code: 'session.busy',
}), { status: 503, headers: { 'content-type': 'application/problem+json', 'registry-session-answer': '1', 'retry-after': '1' } })
globalThis.fetch = async (url, init) => {
  const target = new URL(String(url))
  calls.push([init.method, target.pathname + target.search, new Headers(init.headers).get('authorization'), performance.now()])
  if (target.pathname === '/registry/review/v1/review-tasks' && target.searchParams.get('queue') === 'busy') {
    if (!busyAnswered) {
      busyAnswered = true
      return busy()
    }
  } else if (target.pathname === '/registry/review/v1/review-tasks') {
    reviewsInFlight += 1
    mostReviewsInFlight = Math.max(mostReviewsInFlight, reviewsInFlight)
    if (reviewsInFlight === 6) sixInFlight()
    await reviewsHeld
    reviewsInFlight -= 1
  }
  if (target.pathname.startsWith('/registry/licence-registry/')) return Response.json({ items: [], pageInfo: { nextCursor: null } })
  if (target.pathname === '/registry/review/v1/review-tasks') return Response.json({ items: [], nextCursor: null, status: 'complete' })
  return Response.json({ items: [], nextCursor: null })
}
const products = [
  { id: 'licence-registry', kind: 'breg', baseUrl: base + 'licence-registry' },
  { id: 'review', kind: 'casework', baseUrl: base + 'review' },
]
const seen = []
const handle = async (request, clients, context) => {
  seen.push([[...request.headers.keys()].filter(header => header.startsWith('registry-call') || header === 'authorization'), context])
  // Ten review calls at once: at most six are in flight, the others wait their turn.
  const reviews = Array.from({ length: 10 }, () =>
    clients.casework.call('listReviewTasks', { query: { accessProfile: 'permit-officer' } }))
  await sixArrived
  await new Promise(resolve => setTimeout(resolve, 50))
  assert.equal(reviewsInFlight, 6)
  // A Casework call outside the review routes does not wait for them.
  await clients.casework.call('listReviewResults', { query: { accessProfile: 'permit-officer' } })
  await clients.licences.list('licence', { accessProfile: 'licence-officer' })
  releaseReviews()
  await Promise.all(reviews)
  // A review call answered busy waits for Retry-After, then is sent again.
  await clients.casework.call('listReviewTasks', { query: { accessProfile: 'permit-officer', queue: 'busy' } })
  return Response.json({ ok: true })
}
const queue = defineFunction(handle)({ name: 'review-queue', products, secrets: { apiKey: 'queue-secret' } })
const other = defineFunction(async (_request, clients, context) => {
  assert.throws(() => clients.licences, /does not declare the breg product/)
  return Response.json({ secrets: context.secrets })
})({ name: 'other', products: [products[1]], secrets: { token: 'other-secret' } })
const call = (handler, pass) => handler(new Request('http://127.0.0.1:6789/functions/x', {
  method: 'POST', body: '{}',
  headers: { [callHeaders.pass]: pass, [callHeaders.id]: 'call-7', [callHeaders.caller]: 'page',
    [callHeaders.principal]: 'officer-subject', authorization: 'Bearer browser-token' },
}))
const answer = await call(queue, 'queue-pass')
assert.equal(answer.status, 200, await answer.clone().text())
assert.equal(mostReviewsInFlight, 6)
assert.deepEqual(seen, [[[], { name: 'review-queue', caller: 'page', principal: 'officer-subject', callId: 'call-7', secrets: { apiKey: 'queue-secret' } }]])
assert.ok(Object.isFrozen(seen[0][1]) && Object.isFrozen(seen[0][1].secrets))
// Every product call carried the pass, on the product's own path below the internal listener.
assert.ok(calls.every(([, , authorization]) => authorization === 'Bearer queue-pass'))
const paths = calls.map(([method, path]) => method + ' ' + path)
assert.equal(paths.filter(path => path === 'GET /registry/review/v1/review-tasks?accessProfile=permit-officer').length, 10)
assert.ok(paths.includes('GET /registry/review/v1/review-results?accessProfile=permit-officer'))
assert.ok(paths.includes('GET /registry/licence-registry/v1/records/licences?accessProfile=licence-officer'))
const retried = calls.filter(([, path]) => path.endsWith('queue=busy'))
assert.equal(retried.length, 2)
assert.ok(retried[1][3] - retried[0][3] >= 900, 'the retry waits for Retry-After')
// Each function's context holds only its own secrets.
assert.deepEqual(await (await call(other, 'other-pass')).json(), { secrets: { token: 'other-secret' } })
`, compiled)
})
