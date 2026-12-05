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
  // Builds the installed package and compiles the generated files, and any others given, beside it.
  const compile = (...others: string[]) => {
    const build = spawnSync(process.execPath, [tsc, '-p', join(root, 'tsconfig.browser.json'), '--outDir', join(installed, 'dist')],
      { encoding: 'utf8' })
    assert.equal(build.status, 0, build.stdout + build.stderr)
    const compiled = join(dir, 'compiled')
    const types = spawnSync(process.execPath, [tsc, '--strict', '--target', 'ES2023', '--module', 'NodeNext',
      '--outDir', compiled, join(generated, 'service.ts'), join(generated, 'server.ts'), join(generated, 'routes.ts'), ...others],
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
  assert.doesNotMatch(server, /products\/casework/u)
  const paths = readFileSync(join(generated, 'routes.ts'), 'utf8')
  assert.match(paths, /"renew": "\/api\/functions\/renew"/u)
  assert.match(paths, /"register-business": "\/api\/functions\/register-business"/u)
  assert.match(paths, /export const functions = createFunctionInvoker\(functionPaths\)/u)

  // The handler's clients are there only for a person's page call, so the handler checks for them.
  const typed = join(generated, 'typed-handler.ts')
  writeFileSync(typed, [
    "import { defineFunction } from './server.js'",
    'export const typed = defineFunction(async (_request, clients, context) => {',
    '  if (clients !== undefined) {',
    "    await clients.licences.list('licence', { accessProfile: 'licence-officer' })",
    '    return Response.json({ caller: context.caller, subject: context.person?.subject ?? null })',
    '  }',
    '  // @ts-expect-error A caller that is not a person gets no clients.',
    '  clients.licences',
    '  return new Response(null, { status: 403 })',
    '})',
    '',
  ].join('\n'))
  const compiled = compile(typed)
  runScript(`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const generated = pathToFileURL(process.argv[2] + '/')
const { functionHostAuthorizer, startFunctionHost } = await import(pathToFileURL(process.argv[3]))
globalThis.location = { origin: 'http://127.0.0.1:12345' }
const calls = []
const networkFetch = globalThis.fetch
globalThis.fetch = async (url, init) => {
  calls.push([String(url), new Headers(init.headers), init.method ?? 'GET'])
  if (init.method === 'DELETE') return new Response(null, { status: 204 })
  return Response.json({ items: [], pageInfo: { nextCursor: null } })
}
const { createRegistryClient } = await import(new URL('service.js', generated))
const { defineFunction } = await import(new URL('server.js', generated))
const callHeaders = {
  pass: 'registry-call-pass', id: 'registry-call-id', caller: 'registry-call-caller', deadline: 'registry-call-deadline',
  person: 'registry-call-person',
}
const hidden = ['authorization', 'cookie', 'proxy-authorization', ...Object.values(callHeaders)]
const options = { accessProfile: 'licence-holder', where: { holderId: '00000000-0000-4000-8000-000000000001' } }
await createRegistryClient().licences.list('licence', options)
assert.equal(new URL(calls[0][0]).pathname, '/registry/licence-registry/v1/records/licences')
assert.equal(calls[0][1].get('authorization'), null)
assert.equal(calls[0][1].get('registry-client'), 'page')
// The run prepares each function with its declared products on the internal listener, and where
// the host releases a call's pass.
const prepared = port => ({
  name: 'renew', secrets: {}, release: 'http://127.0.0.1:' + port + '/registry-call-pass',
  products: [{ id: 'licence-registry', kind: 'breg', baseUrl: 'http://127.0.0.1:' + port + '/registry/licence-registry' }],
})
const product = port => 'http://127.0.0.1:' + port + '/registry/licence-registry/v1/records/licences'
const sent = from => calls.slice(from).filter(([, , method]) => method === 'GET').map(([url, headers]) => {
  const target = new URL(url)
  return [target.origin + target.pathname, target.searchParams.get('accessProfile'), headers.get('authorization')]
}).sort()
const released = from => calls.slice(from).filter(([, , method]) => method === 'DELETE')
  .map(([url, headers]) => [url, headers.get('authorization')]).sort()
const settle = () => new Promise(resolve => setImmediate(resolve))
const deadline = String(Date.now() + 10_000)
const handled = new Map()
let completeAdmission
const bothAdmitted = new Promise(resolve => { completeAdmission = resolve })
const bind = defineFunction(async (request, clients, context) => {
  const profile = new URL(request.url).searchParams.get('profile')
  for (const header of hidden) assert.equal(request.headers.get(header), null, header + ' reached the handler')
  assert.equal(request.method, 'POST')
  assert.equal(request.headers.get('content-type'), 'application/json')
  assert.deepEqual(await request.json(), { profile })
  assert.deepEqual([context.caller, context.person, context.deadline], ['page', undefined, Number(deadline)])
  handled.set(profile, request.signal)
  if (handled.size === 2) completeAdmission()
  await bothAdmitted
  await clients.licences.list('licence', profile === 'licence-holder' ? options : { accessProfile: 'licence-officer' })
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
// Without a pass, a caller kind, a call ID and a deadline there is no caller.
for (const call of [
  { id: 'call-1', caller: 'page', deadline }, { pass: 'a,b', id: 'call-1', caller: 'page', deadline },
  { pass: 'synthetic-pass', id: 'call-1', deadline }, { pass: 'synthetic-pass', caller: 'page', deadline },
  { pass: 'synthetic-pass', id: 'call-1', caller: 'robot', deadline }, { pass: 'synthetic-pass', id: 'call-1', caller: 'page' },
  { pass: 'synthetic-pass', id: 'call-1', caller: 'page', deadline: 'soon' },
]) {
  const answer = await handler(request('licence-holder', call))
  assert.equal(answer.status, 401, JSON.stringify(call))
  assert.deepEqual(await answer.json(), { message: 'Sign in to continue.' })
}
assert.equal(calls.length, 1)
const holder = new AbortController()
const officer = new AbortController()
const holderRequest = request('licence-holder', { pass: 'pass-holder', id: 'call-licence-holder', caller: 'page', deadline }, holder.signal)
const officerRequest = request('licence-officer', { pass: 'pass-officer', id: 'call-licence-officer', caller: 'page', deadline }, officer.signal)
await Promise.all([handler(holderRequest), handler(officerRequest)])
await settle()
assert.ok(holderRequest.headers.has(callHeaders.pass) && officerRequest.headers.has(callHeaders.pass))
holder.abort()
assert.ok(handled.get('licence-holder').aborted)
assert.ok(!handled.get('licence-officer').aborted)
// Each product call carries that call's pass, never the browser's credential, and the binding
// releases each pass once its handler has answered.
assert.deepEqual(sent(1), [
  [product(54321), 'licence-holder', 'Bearer pass-holder'],
  [product(54321), 'licence-officer', 'Bearer pass-officer'],
])
assert.deepEqual(released(1), [
  ['http://127.0.0.1:54321/registry-call-pass', 'Bearer pass-holder'],
  ['http://127.0.0.1:54321/registry-call-pass', 'Bearer pass-officer'],
])

// The same binding behind the real private function host, as a preview runs it.
const hostKey = 'synthetic-run-function-host-key-0123456789'
const hostLogs = []
const hosted = []
let hostedAdmission
const bothHosted = new Promise(resolve => { hostedAdmission = resolve })
const hostedHandler = defineFunction(async (request, clients) => {
  const profile = new URL(request.url).searchParams.get('profile')
  hosted.push([profile, request.method, hidden.filter(header => request.headers.has(header)), request.runtime,
    request.headers.get('content-type'), request.headers.get('idempotency-key'), await request.json()])
  if (hosted.length === 2) hostedAdmission()
  await bothHosted
  await clients.licences.list('licence', profile === 'licence-holder' ? options : { accessProfile: 'licence-officer' })
  return new Response(null, { status: 204 })
})(prepared(54322))
const server = await startFunctionHost(new Map([['renew', hostedHandler]]), {
  authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), machineFunctions: new Set(),
  log: message => hostLogs.push(message),
})
const beforeHosted = calls.length
try {
  const post = profile => networkFetch(server.origin + '/functions/renew?profile=' + profile, {
    method: 'POST', body: JSON.stringify({ profile }),
    headers: {
      'x-registry-preview-function': hostKey, [callHeaders.pass]: 'hosted-' + profile, [callHeaders.id]: 'call-' + profile,
      [callHeaders.caller]: 'page', [callHeaders.deadline]: deadline, 'content-type': 'application/json',
      'idempotency-key': 'key-' + profile, cookie: 'session=browser', 'proxy-authorization': 'Basic cHJveHk6cHJveHk=',
    },
  })
  const statuses = await Promise.all([post('licence-holder'), post('licence-officer')])
  assert.deepEqual(statuses.map(response => response.status), [204, 204])
} finally {
  await server.close()
}
await settle()
assert.deepEqual(hosted.sort(), [
  ['licence-holder', 'POST', [], undefined, 'application/json', 'key-licence-holder', { profile: 'licence-holder' }],
  ['licence-officer', 'POST', [], undefined, 'application/json', 'key-licence-officer', { profile: 'licence-officer' }],
])
assert.deepEqual(sent(beforeHosted), [
  [product(54322), 'licence-holder', 'Bearer hosted-licence-holder'],
  [product(54322), 'licence-officer', 'Bearer hosted-licence-officer'],
])
assert.deepEqual(released(beforeHosted).map(([, authorization]) => authorization),
  ['Bearer hosted-licence-holder', 'Bearer hosted-licence-officer'])

// A Coordinator call through the function host has no pass and no person, so it gets no clients.
const observed = []
const sharedHandler = defineFunction(async (request, clients, context) => {
  observed.push([context.caller, clients === undefined, context.person, hidden.filter(header => request.headers.has(header)),
    request.headers.get('idempotency-key')])
  if (clients !== undefined) await clients.licences.list('licence', { accessProfile: 'licence-officer' })
  return new Response(null, { status: 204 })
})(prepared(54323))
const sharedHost = await startFunctionHost(new Map([['renew', sharedHandler]]), {
  authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), machineFunctions: new Set(['renew']),
  log: message => hostLogs.push(message),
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
    [callHeaders.person]: Buffer.from(JSON.stringify({ iss: 'https://forged.example', sub: 'forged', signIn: 'forged' })).toString('base64url'),
  })
  assert.equal(coordinator.status, 204)
  await settle()
  assert.equal(calls.length, before, 'a Coordinator call sends nothing and releases nothing')
  const page = await post({
    'x-registry-preview-function': hostKey, [callHeaders.pass]: 'synthetic-page-pass', [callHeaders.id]: 'call-page',
    [callHeaders.caller]: 'page', [callHeaders.deadline]: deadline,
  })
  assert.equal(page.status, 204)
  await settle()
  assert.deepEqual(calls.slice(before).map(([, headers, method]) => [method, headers.get('authorization')]), [
    ['GET', 'Bearer synthetic-page-pass'], ['DELETE', 'Bearer synthetic-page-pass'],
  ])
} finally {
  await sharedHost.close()
}
assert.deepEqual(observed, [
  ['coordinator', true, undefined, [], 'frozen-key'],
  ['page', false, undefined, [], 'frozen-key'],
])
assert.deepEqual(hostLogs, [])

// Exercise the generated binding independently of the host's header handling: a caller that is
// not a person gets no clients, whatever bearer or pass it brings.
const beforeDirect = calls.length
const direct = await sharedHandler(new Request('http://127.0.0.1:54323/functions/renew', {
  method: 'POST',
  headers: { authorization: 'Bearer unexpected-page-token', [callHeaders.pass]: 'unexpected-pass',
    [callHeaders.caller]: 'coordinator', [callHeaders.id]: 'call-direct', [callHeaders.deadline]: deadline },
}))
await settle()
assert.equal(direct.status, 204)
assert.equal(calls.length, beforeDirect, 'an unexpected bearer or pass must never reach a product for Coordinator')
assert.deepEqual(observed.at(-1), ['coordinator', true, undefined, [], null])

// The page calls a function through the generated invoker, on its own origin, with the page header
// and a key for the call.
const { functions } = await import(new URL('routes.js', generated))
const beforeInvoke = calls.length
assert.equal((await functions.invoke('renew', { body: { licenceId: 'licence-1' } })).status, 200)
const [[invokedUrl, invokedHeaders, invokedMethod]] = calls.slice(beforeInvoke)
assert.deepEqual([invokedUrl, invokedMethod, invokedHeaders.get('registry-client'), invokedHeaders.get('authorization')],
  ['http://127.0.0.1:12345/api/functions/renew', 'POST', 'page', null])
assert.match(invokedHeaders.get('idempotency-key'), /^[0-9a-f-]{36}$/u)
await assert.rejects(functions.invoke('missing'), /Unknown function/u)
`, compiled, join(root, 'preview', 'host.mjs'))
})

test('a function gets a typed client per declared product, a context with its own secrets, and a pass that outlives its answer for waitUntil work', t => {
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
const callHeaders = {
  pass: 'registry-call-pass', id: 'registry-call-id', caller: 'registry-call-caller', deadline: 'registry-call-deadline',
  person: 'registry-call-person',
}
const listener = 'http://127.0.0.1:54400'
const calls = []
globalThis.fetch = async (url, init) => {
  const target = new URL(String(url))
  calls.push([init.method ?? 'GET', target.pathname + target.search, new Headers(init.headers).get('authorization')])
  if (init.method === 'DELETE') return new Response(null, { status: 204 })
  if (target.searchParams.get('hold') === 'yes') {
    await new Promise((_resolve, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason), { once: true }))
  }
  if (target.pathname.startsWith('/registry/licence-registry/')) return Response.json({ items: [], pageInfo: { nextCursor: null } })
  return Response.json({ items: [], nextCursor: null })
}
const lines = []
console.error = line => { lines.push(line) }
const products = [
  { id: 'licence-registry', kind: 'breg', baseUrl: listener + '/registry/licence-registry' },
  { id: 'review', kind: 'casework', baseUrl: listener + '/registry/review' },
]
let backgroundDone
const background = new Promise(resolve => { backgroundDone = resolve })
const seen = []
const queue = defineFunction(async (request, clients, context) => {
  seen.push([[...request.headers.keys()].filter(header => header.startsWith('registry-call') || header === 'authorization'), context])
  await clients.casework.call('listReviewResults', { query: { accessProfile: 'permit-officer' } })
  // Work that continues after the answer still reaches the products with the call's pass.
  context.waitUntil((async () => {
    await new Promise(resolve => setTimeout(resolve, 50))
    await clients.licences.list('licence', { accessProfile: 'licence-officer' })
    backgroundDone()
  })())
  context.waitUntil(Promise.reject(new Error('synthetic background failure')))
  context.log('first line\\nsecond line')
  return Response.json({ ok: true })
})({ name: 'review-queue', products, release: listener + '/registry-call-pass', secrets: { apiKey: 'queue-secret' } })
const deadline = Date.now() + 10_000
const facts = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url')
// The person facts as the session service sends them.
const officer = { iss: 'https://issuer.example', sub: 'officer-subject', signIn: 'officer' }
const call = (handler, pass, extra = {}) => handler(new Request('http://127.0.0.1:6789/functions/x', {
  method: 'POST', body: '{}',
  headers: {
    [callHeaders.pass]: pass, [callHeaders.id]: 'call-7', [callHeaders.caller]: 'page', [callHeaders.deadline]: String(deadline),
    [callHeaders.person]: facts(officer), authorization: 'Bearer browser-token', ...extra,
  },
}))
const answer = await call(queue, 'queue-pass')
assert.equal(answer.status, 200, await answer.clone().text())
// The answer comes before the waitUntil work, and the pass is released only once that work settles.
assert.ok(!calls.some(([method]) => method === 'DELETE'))
await background
await new Promise(resolve => setTimeout(resolve, 20))
assert.deepEqual(calls, [
  ['GET', '/registry/review/v1/review-results?accessProfile=permit-officer', 'Bearer queue-pass'],
  ['GET', '/registry/licence-registry/v1/records/licences?accessProfile=licence-officer', 'Bearer queue-pass'],
  ['DELETE', '/registry-call-pass', 'Bearer queue-pass'],
])
const [[headers, context]] = seen
assert.deepEqual(headers, [])
assert.deepEqual(Object.keys(context).sort(), ['caller', 'deadline', 'log', 'person', 'secrets', 'signal', 'waitUntil'])
assert.equal(context.caller, 'page')
assert.deepEqual(context.person, { subject: 'officer-subject', issuer: 'https://issuer.example', signInKind: 'officer' })
assert.equal(context.deadline, deadline)
assert.deepEqual(context.secrets, { apiKey: 'queue-secret' })
assert.ok(Object.isFrozen(context) && Object.isFrozen(context.person) && Object.isFrozen(context.secrets))
assert.ok(!context.signal.aborted)
assert.deepEqual(lines, [
  'Function review-queue call call-7: first line',
  'Function review-queue call call-7: second line',
  'Function review-queue call call-7: Work passed to waitUntil failed: synthetic background failure',
])

// The person comes from the gateway's one header of facts. Without it the call names no person, and
// facts the binding cannot read, a missing issuer included, refuse the call before the handler runs.
const people = []
const who = defineFunction(async (_request, _clients, context) => {
  people.push(context.person)
  return new Response(null, { status: 204 })
})({ name: 'who', products, secrets: {} })
const whoCall = person => who(new Request('http://127.0.0.1:6789/functions/who', {
  method: 'POST',
  headers: {
    [callHeaders.pass]: 'who-pass', [callHeaders.id]: 'call-8', [callHeaders.caller]: 'page', [callHeaders.deadline]: String(deadline),
    ...(person === undefined ? {} : { [callHeaders.person]: person }),
  },
}))
assert.equal((await whoCall(undefined)).status, 204)
assert.equal((await whoCall(facts({ ...officer, sub: 'caf\u00e9-subject' }))).status, 204)
assert.deepEqual(people, [undefined, { subject: 'caf\u00e9-subject', issuer: 'https://issuer.example', signInKind: 'officer' }])
assert.ok(Object.isFrozen(people[1]))
const { iss: _iss, ...withoutIssuer } = officer
for (const person of [
  'not base64url!', facts('not json'), facts([officer]), facts(withoutIssuer), facts({ ...officer, signIn: undefined }),
  facts({ ...officer, sub: '' }), facts({ ...officer, sub: 'officer\\nsubject' }), facts({ ...officer, iss: 7 }),
  facts({ ...officer, iss: null }), facts({ ...officer, iss: '' }),
  facts({ ...officer, roles: ['officer'] }), facts({ subject: 'officer-subject', issuer: 'https://issuer.example', signInKind: 'officer' }),
  facts({ ...officer, sub: 'x'.repeat(1025) }), Buffer.from([0x7b, 0xff, 0x7d]).toString('base64url'), 'a'.repeat(4097),
]) {
  const answer = await whoCall(person)
  assert.equal(answer.status, 401, person)
  assert.deepEqual(await answer.json(), { message: 'Sign in to continue.' })
}
assert.equal(people.length, 2)

// The context's signal aborts at the call's deadline, and so does every product call still running.
const slow = defineFunction(async (_request, clients, context) => {
  await assert.rejects(clients.casework.call('listReviewResults', { query: { accessProfile: 'permit-officer', hold: 'yes' } }))
  assert.ok(context.signal.aborted)
  return new Response(null, { status: 204 })
})({ name: 'slow', products, secrets: {} })
const startedAt = performance.now()
const short = await call(slow, 'slow-pass', { [callHeaders.deadline]: String(Date.now() + 150) })
assert.equal(short.status, 204)
assert.ok(performance.now() - startedAt < 5_000)

// Each function's context holds only its own secrets, and an undeclared product has no client.
const other = defineFunction(async (_request, clients, context) => {
  assert.throws(() => clients.licences, /does not declare the breg product/)
  return Response.json({ secrets: context.secrets })
})({ name: 'other', products: [products[1]], secrets: { token: 'other-secret' } })
assert.deepEqual(await (await call(other, 'other-pass')).json(), { secrets: { token: 'other-secret' } })
`, compiled)
})
