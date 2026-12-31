import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { generatePreviewFunctionBinding, generateService, type PreviewFunction } from '../generate-service.ts'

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

// The call as the platform sends it to the function host, and what the host gives the binding.
const callFixtures = String.raw`
const callId = '0af7651916cd43dd8448eb211c80319c'
const pass = 'rsp1_abcdefgh_' + 'A'.repeat(43)
const encode = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url')
const person = { kind: 'person', via: 'page', person: {
  subject: 'holder-subject', issuer: 'https://issuer.example', signInKind: 'holder', claims: { locale: 'en' },
} }
const machineCaller = { kind: 'service', via: 'machine', role: null, clientId: 'batch-permits' }
const logs = []
const hostCall = (overrides = {}) => ({
  productsUrl: '127.0.0.1:54321', secrets: {}, bundleDigest: 'b'.repeat(64), declarationDigest: 'd'.repeat(64),
  serviceId: 'licensing', limits: { timeoutSeconds: 10, bodyBytes: 1048576 }, log: line => logs.push(line), ...overrides,
})
const platformHeaders = (overrides = {}) => Object.fromEntries(Object.entries({
  'registry-call-pass': pass, 'registry-call-id': callId, 'registry-call-timeout': '10000',
  'registry-call-caller': encode(person), ...overrides,
}).filter(([, value]) => value !== undefined))
const settle = () => new Promise(resolve => setTimeout(resolve, 20))
// A synthetic peer publishes the same events as a completed Undici request.
const peerDispatch = (method, statusCode = 204, headers) => {
  const { channel } = process.getBuiltinModule('node:diagnostics_channel')
  const request = { method }
  channel('undici:request:create').publish({ request })
  if (statusCode === null) channel('undici:request:error').publish({ request })
  else {
    channel('undici:request:headers').publish({ request, response: { statusCode, headers } })
    channel('undici:request:trailers').publish({ request })
  }
}
`

// A Session double for a person's page calls. Session holds a page call's
// pass, so the double mints it in the run's pass store and answers each
// product swap through the run's Session pass forwarder. swap(authority)
// returns the bearer Session would attach, or the Response Session answers.
// A real run's functions run in a child process, so a swap's relay is never a
// handler's own traffic: here, in one process, the double marks it as host
// traffic, as the gateway marks its own relays.
const pageSessionFixture = String.raw`
async function pageSession(previewUrl, { passes, sessionProducts, serviceProducts = {}, functionProducts = {},
  functionServiceProducts = {}, actorProducts = Object.keys(sessionProducts), swap = () => assert.fail('no product swap expected') }) {
  const { callTraceparent, callerHeader, functionCallHeaders, functionDoorHeaders, newCallId } =
    await import(new URL('call-pass.mjs', previewUrl))
  const { createSessionPassForwarder } = await import(new URL('gateway.mjs', previewUrl))
  const relayTraces = new Map()
  const relay = (request, response) => {
    const trace = callTraceparent(newCallId())
    relayTraces.set(request.headers.authorization, trace)
    const tracker = globalThis[Symbol.for('@registrystack/client/functions/dispatch')]
    const send = () => forwarder(request, response)
    return tracker === undefined ? send() : tracker.sendOwned(trace, send)
  }
  const session = {
    async actor() { return { kind: 'actor', actor: 'holder' } },
    async check({ target }) {
      const [path] = target.split('?')
      if (!path.startsWith('/api/functions/')) return { kind: 'allow', headers: new Headers() }
      const name = path.split('/')[3]
      const callId = newCallId()
      const pass = passes.mint({
        owner: 'holder', functionName: name, callId, deadline: performance.now() + 10_000, declarationDigest: 'd'.repeat(64),
        products: functionProducts[name] ?? [], serviceProducts: functionServiceProducts[name]?.products,
        forward: relay,
      })
      return { kind: 'allow', headers: new Headers({
        [functionCallHeaders.pass]: pass, [functionCallHeaders.id]: callId, [functionCallHeaders.timeout]: '10000',
        [functionCallHeaders.caller]: callerHeader(person), traceparent: callTraceparent(callId),
      }) }
    },
    async passCheck({ headers }) {
      const trace = relayTraces.get(headers.get('authorization'))
      relayTraces.delete(headers.get('authorization'))
      const call = passes.find(headers.get('authorization').slice('Bearer '.length))
      const answer = await swap(headers.get(functionDoorHeaders.authority))
      if (answer instanceof Response) return { kind: 'answer', response: answer }
      const checked = new Headers(headers)
      checked.set('authorization', answer)
      checked.set(functionCallHeaders.id, call.callId)
      checked.set(functionCallHeaders.timeout, String(Math.max(1, Math.ceil(call.deadline - performance.now()))))
      checked.set('traceparent', trace)
      return { kind: 'allow', headers: checked }
    },
    accessActor(_headers, id) { return actorProducts.includes(id) ? { actor: 'holder', profile: null } : undefined },
    accessService(_headers, id) { return Object.hasOwn(serviceProducts, id) ? { profile: null } : undefined },
    async release(pass) { passes.end(pass) },
  }
  const forwarder = createSessionPassForwarder({ session, products: sessionProducts, serviceProducts })
  return session
}
// A Session problem answer, marked as Session's own.
const sessionAnswer = (status, kind, headers = {}) => Response.json({
  type: 'https://id.registrystack.org/problems/registry-platform/session/' + kind, status, code: 'session.' + kind,
}, { status, headers: { 'content-type': 'application/problem+json', 'registry-session-answer': '1', ...headers } })
`

test('a public binding uses service authority, suppresses request logs, and reports product refusals', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-public-function', 'find',
    '--preview-service-function', 'find=licence-registry:breg')
  assert.equal(result.status, 0, result.stderr)
  runScript(`
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { join } from 'node:path'
const { defineFunction } = await import(join(process.argv[2], 'server.js'))
${callFixtures}
const ended = []
const swaps = []
const server = createServer((request, response) => {
  if (request.url === '/registry-call-pass') {
    ended.push(request.headers)
    response.writeHead(204).end()
  } else {
    swaps.push(request.headers)
    response.writeHead(403, { 'content-type': 'application/problem+json' }).end(JSON.stringify({
      type: 'https://id.registrystack.org/problems/registry-breg/profile/not-authorized', title: 'Forbidden', status: 403,
      code: 'profile.not-authorized',
    }))
  }
})
server.listen(0, '127.0.0.1')
await once(server, 'listening')
try {
  const caller = { kind: 'public', via: 'public' }
  const handler = defineFunction('find', async (request, ctx) => {
    assert.deepEqual(ctx.caller, caller)
    assert.equal(request.headers.get('cookie'), null)
    assert.equal(request.headers.get('user-agent'), null)
    assert.equal('asCaller' in ctx, false)
    ctx.log.info('visitor input')
    if (new URL(request.url).search === '?product') {
      await ctx.asService.licences.list('licence', {
        accessProfile: 'licence-holder', where: { holderId: '00000000-0000-4000-8000-000000000001' },
      })
    }
    return new Response('local result', { status: 422, headers: {
      'set-cookie': 'forged=test', 'cache-control': 'public, max-age=60', 'traceparent': 'visitor-trace',
    } })
  })
  const request = suffix => new Request('https://app.example/api/functions/find' + suffix, {
    headers: platformHeaders({ 'registry-call-caller': encode(caller), cookie: 'visitor=fixture',
      'user-agent': 'visitor-agent' }),
  })
  const host = hostCall({ productsUrl: '127.0.0.1:' + server.address().port })
  const local = await handler.handle(request(''), host)
  const remote = await handler.handle(request('?product'), host)
  const hostRemapped = await handler.handle(request(''), { ...host, publicResponseStatus: Promise.resolve(500) })
  assert.equal(local.status, 422)
  assert.equal(await local.text(), 'local result')
  assert.equal(remote.status, 403)
  assert.equal((await remote.json()).traceId, undefined)
  assert.equal(await hostRemapped.text(), 'local result')
  for (const answer of [local, remote]) {
    assert.equal(answer.headers.get('cache-control'), 'no-store')
    for (const header of ['set-cookie', 'traceparent', 'registry-call-id', 'registry-function-outcome']) {
      assert.equal(answer.headers.get(header), null, header)
    }
  }
  for (let attempt = 0; ended.length < 3 && attempt < 40; attempt++) await settle()
  assert.equal(swaps.length, 1)
  assert.equal(swaps[0]['registry-function-authority'], 'service')
  assert.equal(swaps[0]['registry-declaration-digest'], host.declarationDigest)
  assert.equal(swaps[0].authorization, 'Bearer ' + pass)
  assert.deepEqual(ended.map(record => [record['registry-function-status'], record['registry-function-product-refused']]).sort(),
    [['403', 'true'], ['422', undefined], ['500', undefined]])
  assert.deepEqual(logs, [])
} finally {
  server.close()
}
`, compile())
})

test('public preview releases each pass with the status delivered by the gateway', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-public-function', 'find',
    '--preview-service-function', 'find=licence-registry:breg')
  assert.equal(result.status, 0, result.stderr)
  runScript(`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { join } from 'node:path'
import { setTimeout as wait } from 'node:timers/promises'
import { gzipSync } from 'node:zlib'
const [compiled, packageRoot] = process.argv.slice(2)
const { build } = await import(join(packageRoot, 'node_modules/esbuild/lib/main.js'))
const { assertRawBytesEqual, rawHttpRequest } = await import(
  join(packageRoot, '../../deploy/examples/business-registration/tests/raw-http.mjs'))
const preview = join(packageRoot, 'preview')
const { createFunctionGenerations } = await import(join(preview, 'function-generation.mjs'))
const { previewPolicy, startPreviewGateway } = await import(join(preview, 'gateway.mjs'))
const { functionHostAuthorizer, startFunctionHost } = await import(join(preview, 'host.mjs'))
const { functionCallHeaders, functionDoorHeaders, publicCallerHeader } = await import(join(preview, 'call-pass.mjs'))
const size = 4 * 1024 * 1024
const cases = new Map([
  ['fit', { digit: '1', status: 200, bytes: gzipSync(new Uint8Array(size)) }],
  ['oversized', { digit: '2', status: 200, bytes: gzipSync(new Uint8Array(size + 1), { level: 0 }) }],
  ['undecodable', { digit: '3', status: 200, bytes: Buffer.from('test fixture') }],
  ['empty', { digit: '4', status: 204, bytes: Buffer.alloc(0) }],
])
const module = join(compiled, 'find.mjs')
await build({ stdin: { resolveDir: compiled, contents: [
  "import { gzipSync } from 'node:zlib'",
  "import { defineFunction } from './server.js'",
  "export default defineFunction('find', request => {",
  "  const route = new URL(request.url).pathname.split('/').pop()",
  "  if (route === 'empty') return new Response(null, { status: 204 })",
  "  const bytes = 4 * 1024 * 1024 + (route === 'oversized' ? 1 : 0)",
  "  const body = route === 'undecodable' ? Buffer.from('test fixture')",
  "    : gzipSync(new Uint8Array(bytes), route === 'oversized' ? { level: 0 } : {})",
  "  return new Response(body, { headers: { 'content-encoding': 'gzip', 'content-length': String(body.byteLength) } })",
  "})",
].join('\\n') }, bundle: true, platform: 'node', format: 'esm', target: 'node24', outfile: module })
const releases = []
const finished = Promise.withResolvers()
const server = createServer((request, response) => {
  assert.equal(request.method, 'DELETE')
  assert.equal(request.url, '/registry-call-pass')
  releases.push([routesForPass.get(request.headers.authorization), Number(request.headers[functionDoorHeaders.status])])
  response.writeHead(204).end()
  if (releases.length === cases.size) finished.resolve()
})
server.listen(0, '127.0.0.1')
await once(server, 'listening')
const passFor = digit => 'rsp1_fixture2_' + digit.repeat(43)
const routesForPass = new Map([...cases].map(([route, { digit }]) => ['Bearer ' + passFor(digit), route]))
const policy = { page: '/', functions: ['find'], publicFunctions: ['find'], actors: { staff: { breg: {} } } }
const generations = createFunctionGenerations({
  childEntry: join(preview, 'function-child.mjs'), pointer: join(compiled, 'pointer.json'),
  async load() {
    return {
      staticFiles: new Map([['/', { data: Buffer.from('Preview'), type: 'text/html; charset=utf-8' }]]),
      policy: previewPolicy(policy), functionTimeouts: { find: 10_000 }, machineFunctions: new Set(),
      functionLimits: { find: { bodyBytes: 1_048_576, concurrency: { total: 4, perCaller: 4 } } },
      functions: [{ name: 'find', module, log: () => {}, host: {
        productsUrl: '127.0.0.1:' + server.address().port, secrets: {}, bundleDigest: 'b'.repeat(64),
        declarationDigest: 'd'.repeat(64), serviceId: 'licensing', limits: { timeoutSeconds: 10, bodyBytes: 1_048_576 },
      } }],
    }
  },
})
let host
let gateway
try {
  await generations.start()
  const functionKey = 'disposable-preview-host-key-fixture'
  host = await startFunctionHost(undefined, {
    authorize: functionHostAuthorizer(functionKey), machineOnly: new Set(), machineFunctions: new Set(), generations,
  })
  const session = {
    async check({ target }) {
      const { digit } = cases.get(target.split('/').pop())
      const id = digit.repeat(32)
      return { kind: 'allow', headers: new Headers({
        [functionCallHeaders.id]: id, [functionCallHeaders.pass]: passFor(digit),
        [functionCallHeaders.timeout]: '10000', [functionCallHeaders.caller]: publicCallerHeader,
        traceparent: '00-' + id + '-' + digit.repeat(16) + '-01',
      }) }
    },
    async release() { assert.fail('the binding releases a started call') },
  }
  gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'licences', breg: host.origin, preview: policy,
    application: host.origin, functionKey, session, generations,
  })
  await Promise.all([...cases].map(async ([route, expected]) => {
    const answer = await rawHttpRequest(gateway.origin + '/api/functions/find/' + route, { method: 'GET' })
    assert.equal(answer.status, expected.status, route)
    if (expected.status === 200) {
      assert.equal(answer.headers['content-encoding'], 'gzip', route)
      assert.equal(answer.headers['content-length'], String(expected.bytes.byteLength), route)
    }
    assertRawBytesEqual(answer.body, expected.bytes, route)
  }))
  await Promise.race([finished.promise, wait(3000, null, { ref: false }).then(() => assert.fail('each pass must end'))])
  assert.deepEqual(releases.sort(), [...cases].map(([route, { status }]) => [route, status]).sort())
} finally {
  await gateway?.close()
  await host?.close()
  await generations.close()
  server.close()
}
`, compile(), root)
})

function connectionPreviewProject(t: TestContext) {
  const project = previewProject(t)
  assert.equal(project.generate('--author-profile', 'licences=licence-holder').status, 0)
  const manifest = {
    functions: [
      { id: 'assess', connections: [{ name: 'ledger', kind: 'postgres' }, { name: 'mainframe', kind: 'tcp' }] },
      { id: 'check', connections: [{ name: 'mainframe', kind: 'tcp' }] },
      { id: 'plain', connections: [] },
    ],
  } as const
  const registers = { licences: { member: 'licences', kind: 'breg' } } as const
  const register = join(project.generated, 'service.licences.ts')
  const server = generateService({
    registers: { licences: { register: 'breg-project-0' } }, products: [],
  }, { entry: 'preview-server', registers: { licences: { source: register, import: './service.licences.js' } } })
  const functions = Object.fromEntries(manifest.functions.map(({ id, connections }) => [id, {
    page: true, products: {}, connections,
  }]))
  writeFileSync(join(project.generated, 'server.ts'), server + '\n' + generatePreviewFunctionBinding({ registers, functions }))
  return project
}

test('the generated binding hands each function its own typed manifest connections', t => {
  const { generated, compile } = connectionPreviewProject(t)
  const entry = join(generated, 'connection-types.ts')
  writeFileSync(entry, [
    "import { defineFunction, type HostCall, type HostConnection } from './server.js'",
    "import type { PostgresConnection } from '@registrystack/client/functions'",
    "import { fakeContext } from '@registrystack/client/functions/testing'",
    "type AssertEqual<A, B> = [A] extends [B] ? [B] extends [A] ? true : never : never",
    "export function hostValues(host: HostCall): HostConnection | undefined { return host.connections.ledger }",
    "export const hostPostgresDefault: HostConnection = {",
    "  kind: 'postgres', host: 'connection-ledger', port: 15432, database: 'ledger_db',",
    "  user: 'fixture-user', password: 'fixture-password', tls: { serverName: 'ledger.example' },",
    "}",
    "export const hostPostgresWithCa: HostConnection = {",
    "  kind: 'postgres', host: 'connection-ledger', port: 15432, database: 'ledger_db',",
    "  user: 'fixture-user', password: 'fixture-password',",
    "  tls: { serverName: 'ledger.example', ca: '-----BEGIN CERTIFICATE-----\\nfixture\\n-----END CERTIFICATE-----\\n' },",
    "}",
    "export const hostTcp: HostConnection = { kind: 'tcp', host: 'mainframe.example', port: 3270 }",
    "// @ts-expect-error The legacy URL string shape is no longer a HostConnection.",
    "export const legacyHostPostgres: HostConnection = { kind: 'postgres', url: 'postgresql://fixture@ledger.example/db' }",
    "export const assess = defineFunction('assess', (_request, ctx) => {",
    "  const ledger: PostgresConnection = ctx.connections.ledger",
    "  const exactKeys: AssertEqual<keyof PostgresConnection, 'host' | 'port' | 'database' | 'user' | 'password' | 'ssl'> = true",
    "  const exactSslKeys: AssertEqual<keyof PostgresConnection['ssl'], 'rejectUnauthorized' | 'ca' | 'servername' | 'checkServerIdentity'> = true",
    "  const strictTls: AssertEqual<typeof ledger.ssl.rejectUnauthorized, true> = true",
    "  const verify: (host: string, certificate: never) => Error | undefined = ledger.ssl.checkServerIdentity",
    "  const verifyArity: AssertEqual<Parameters<typeof ledger.ssl.checkServerIdentity>['length'], 2> = true",
    "  const verifyReturn: AssertEqual<ReturnType<typeof ledger.ssl.checkServerIdentity>, Error | undefined> = true",
    "  const endpoint: { readonly host: string; readonly port: number } = ctx.connections.mainframe",
    "  // @ts-expect-error A PostgreSQL connection is an object, not a URL string.",
    "  const legacyUrl: string = ctx.connections.ledger",
    "  // @ts-expect-error The URL string is gone from PostgresConnection.",
    "  void ctx.connections.ledger.url",
    "  // @ts-expect-error Migration metadata does not reach a call.",
    "  void ctx.connections.ledger.migrations",
    "  // @ts-expect-error A PostgreSQL connection cannot be changed.",
    "  ctx.connections.ledger.port = 5433",
    "  // @ts-expect-error TLS verification settings cannot be changed.",
    "  ctx.connections.ledger.ssl.rejectUnauthorized = false",
    "  // @ts-expect-error TLS identity callback cannot be replaced.",
    "  ctx.connections.ledger.ssl.checkServerIdentity = () => undefined",
    "  // @ts-expect-error An endpoint cannot be changed.",
    "  ctx.connections.mainframe.port = 3",
    "  void [exactKeys, exactSslKeys, strictTls, verify, verifyArity, verifyReturn, legacyUrl]",
    "  return Response.json({ host: ledger.host, port: ledger.port, database: ledger.database, hasCa: typeof ledger.ssl.ca === 'string', servername: ledger.ssl.servername, endpoint })",
    "})",
    "export const check = defineFunction('check', (_request, ctx) => {",
    "  // @ts-expect-error The manifest gives this function only the TCP connection.",
    "  void ctx.connections.ledger",
    "  return Response.json(ctx.connections.mainframe)",
    "})",
    "export const plain = defineFunction('plain', (_request, ctx) => {",
    "  // @ts-expect-error This function has no declared connections.",
    "  void ctx.connections.mainframe",
    "  return new Response(null, { status: 204 })",
    "})",
    "export const stub = fakeContext('check', { connections: { mainframe: { host: 'fixture.example', port: 3270 } } })",
    "export const assessStub = fakeContext('assess', { connections: {",
    "  ledger: { host: 'connection-ledger', port: 15432, database: 'ledger_db', user: 'fixture-user', password: 'fixture-password',",
    "    ssl: { rejectUnauthorized: true, servername: 'ledger.example', checkServerIdentity: () => undefined } },",
    "  mainframe: { host: 'fixture.example', port: 3270 },",
    "} })",
    "",
  ].join('\n'))
  const compiled = compile(entry)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
globalThis.fetch = async () => new Response(null, { status: 204 })
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const user = ['fixture', 'user'].join(' @')
const password = ['fixture', 'pass'].join('@:/%')
const encodedPassword = encodeURIComponent(password)
const doubleEncodedPassword = encodeURIComponent(encodedPassword)
const credential = ['fixture', 'value'].join(' +')
const multilineSecret = 'canary-first-line\ncanary-second-line'
const testCaPem = '-----BEGIN CERTIFICATE-----\n' + Buffer.from('synthetic-ca-fixture').toString('base64') + '\n-----END CERTIFICATE-----\n'
const ledger = {
  kind: 'postgres', host: 'connection-ledger', port: 15432, database: 'ledger_db',
  user, password, tls: { serverName: 'ledger.example', ca: testCaPem },
}
const authorUrl = 'postgresql://' + encodeURIComponent(user) + ':' + encodedPassword
  + '@' + ledger.host + ':' + ledger.port + '/' + encodeURIComponent(ledger.database)
const secretCanaries = [password, encodedPassword, doubleEncodedPassword, credential, encodeURIComponent(credential)]
const allCanaries = [authorUrl, ...secretCanaries, 'canary-first-line', 'canary-second-line']
const mainframe = { kind: 'tcp', host: 'mainframe.example', port: 3270 }
const available = { ledger, mainframe, ignored: { kind: 'tcp', host: 'other.example', port: 77 } }
let calls = 0
const observed = []
const report = (_request, ctx) => {
  calls++
  assert.ok(Object.isFrozen(ctx.connections))
  if (ctx.connections.ledger) {
    const pg = ctx.connections.ledger
    assert.ok(Object.isFrozen(pg))
    assert.ok(Object.isFrozen(pg.ssl))
    assert.deepEqual(Object.keys(pg).sort(), ['database', 'host', 'password', 'port', 'ssl', 'user'])
    assert.equal(pg.host, ledger.host)
    assert.equal(pg.port, ledger.port)
    assert.equal(pg.database, ledger.database)
    assert.equal(pg.user, ledger.user)
    assert.equal(pg.password === password, true, 'postgres password must match host input')
    assert.deepEqual(Object.keys(pg.ssl).sort(), ['ca', 'checkServerIdentity', 'rejectUnauthorized', 'servername'])
    assert.equal(pg.ssl.rejectUnauthorized, true)
    assert.equal(pg.ssl.ca === testCaPem, true, 'postgres ssl.ca must match configured CA')
    assert.equal(pg.ssl.servername, 'ledger.example')
    assert.equal(typeof pg.ssl.checkServerIdentity, 'function')
  }
  if (ctx.connections.mainframe) assert.ok(Object.isFrozen(ctx.connections.mainframe))
  observed.push({ keys: Object.keys(ctx.connections).sort(), mainframe: ctx.connections.mainframe })
  return Response.json({ keys: Object.keys(ctx.connections).sort(), ...(ctx.connections.mainframe ? { mainframe: ctx.connections.mainframe } : {}) })
}
const request = () => new Request('https://app.example/api/functions/assess', { headers: platformHeaders() })
const host = hostCall({ connections: available })
const assess = defineFunction('assess', report)
const check = defineFunction('check', report)
const plain = defineFunction('plain', report)
const endpoint = { host: mainframe.host, port: mainframe.port }
assert.deepEqual(await (await assess.handle(request(), host)).json(), { keys: ['ledger', 'mainframe'], mainframe: endpoint })
assert.deepEqual(await (await check.handle(request(), host)).json(), { keys: ['mainframe'], mainframe: endpoint })
assert.deepEqual(await (await plain.handle(request(), host)).json(), { keys: [] })
assert.deepEqual(await (await plain.handle(request(), hostCall())).json(), { keys: [] })
assert.equal(observed.length, 4)
for (const connections of [
  { mainframe },
  { ...available, ledger: mainframe },
  { ...available, ledger: { kind: 'postgres', url: authorUrl } },
]) {
  const failed = await assess.handle(request(), hostCall({ connections }))
  assert.equal(failed.status, 500)
  assert.equal((await failed.json()).code, 'function.failed')
}
assert.equal(calls, 4)
const inspected = defineFunction('assess', (_request, ctx) => {
  assert.deepEqual(Object.keys(ctx.connections), ['ledger', 'mainframe'])
  return new Response(null, { status: 429 })
})
assert.equal((await inspected.handle(request(), host)).status, 429)
const maybeWritten = defineFunction('assess', (_request, ctx) => {
  assert.deepEqual(ctx.connections.mainframe, endpoint)
  return new Response(null, { status: 429 })
})
const limited = await maybeWritten.handle(request(), host)
assert.equal(limited.status, 503)
assert.equal((await limited.json()).outcomeUnknown, true)
const connectionRefusal = defineFunction('assess', (_request, ctx) => {
  assert.equal(ctx.connections.ledger.host, ledger.host)
  return new Response(null, {
    status: 422, headers: { 'registry-function-outcome': 'known' },
  })
})
const refused = await connectionRefusal.handle(request(), host)
assert.equal(refused.status, 422)
assert.equal(refused.headers.get('registry-function-outcome'), 'unknown')
const readThenRefused = await defineFunction('assess', (_request, ctx) => {
  assert.equal(ctx.connections.ledger.database, ledger.database)
  return new Response('Check the input', { status: 422 })
}).handle(request(), host)
assert.equal(readThenRefused.status, 422)
assert.equal(readThenRefused.headers.get('registry-function-outcome'), 'unknown')
assert.equal(await readThenRefused.text(), 'Check the input')
const failure = defineFunction('assess', (_request, ctx) => {
  const pg = ctx.connections.ledger
  const builtUrl = 'postgresql://' + encodeURIComponent(pg.user) + ':' + encodeURIComponent(pg.password)
    + '@' + pg.host + ':' + pg.port + '/' + encodeURIComponent(pg.database)
  ctx.log.warn(multilineSecret)
  ctx.log.warn(pg.password)
  ctx.log.warn(encodedPassword)
  ctx.log.warn(doubleEncodedPassword)
  ctx.log.warn(builtUrl)
  throw new Error('Cannot open ' + builtUrl + ' as ' + user + ' (' + secretCanaries.join(', ') + ')')
})
const diagnostics = { connections: available, secrets: { fixture: credential, multiline: multilineSecret } }
const problem = await (await failure.handle(request(), hostCall({ ...diagnostics, dev: { showErrors: true } }))).json()
const failureSerialized = JSON.stringify({ logs, problem })
assert.equal(allCanaries.some(value => failureSerialized.includes(value)), false, 'diagnostics must redact synthetic credentials')
const expectedSuffix = ' as ' + user + ' (' + secretCanaries.map(() => '[redacted]').join(', ') + ')'
assert.equal(
  typeof problem.detail === 'string' && problem.detail.startsWith('Cannot open ')
    && problem.detail.endsWith(expectedSuffix) && problem.detail.includes('[redacted]'),
  true,
  'problem detail must redact author-built URL and synthetic password variants',
)
const warnLines = logs.filter(entry => entry.level === 'warn').slice(-6).map(entry => entry.message)
assert.equal(warnLines.length, 6)
assert.equal(warnLines.every(line => line.includes('[redacted]')), true, 'warn logs must redact synthetic credentials')
assert.equal(problem.outcomeUnknown, true)
const driverAuthority = ['fixture-adapter', 'fixture-user-info'].join('@')
const driverFailure = defineFunction('assess', () => {
  throw new Error('Cannot open postgresql://' + driverAuthority + '@ledger.example/db')
})
const rewritten = await (await driverFailure.handle(request(), hostCall({ ...diagnostics, dev: { showErrors: true } }))).json()
assert.equal(JSON.stringify({ logs, rewritten }).includes('fixture-user-info'), false, 'driver authority must be redacted')
assert.equal(rewritten.detail, 'Cannot open postgresql://[redacted]@ledger.example/db')
for (const showErrors of [false, true]) {
  const authored = defineFunction('assess', (_request, ctx) => {
    const pg = ctx.connections.ledger
    const builtUrl = 'postgresql://' + encodeURIComponent(pg.user) + ':' + encodeURIComponent(pg.password)
      + '@' + pg.host + ':' + pg.port + '/' + encodeURIComponent(pg.database)
    throw new FunctionProblem(422, 'application.ledger-refused', 'Cannot open ' + builtUrl + ' (' + pg.password + ')', {
      title: 'Ledger refused ' + user,
      metadata: [{ toJSON: () => ({ values: secretCanaries, url: builtUrl, [credential]: 'field', kept: 'useful' }) }],
    })
  })
  const answer = await authored.handle(request(), hostCall({ ...diagnostics, dev: { showErrors } }))
  assert.equal(answer.status, 422)
  assert.equal(answer.headers.get('registry-function-outcome'), 'unknown')
  const body = await answer.json()
  assert.equal(
    typeof body.detail === 'string' && body.detail.startsWith('Cannot open ')
      && body.detail.endsWith(' ([redacted])') && body.detail.includes('[redacted]'),
    true,
    'FunctionProblem detail must redact author-built URL and password',
  )
  assert.equal(body.title, 'Ledger refused ' + user)
  const entry = Array.isArray(body.metadata) ? body.metadata[0] : undefined
  assert.equal(
    entry !== undefined
      && Array.isArray(entry.values) && entry.values.length === secretCanaries.length
      && entry.values.every(value => value === '[redacted]')
      && typeof entry.url === 'string' && entry.url.includes('[redacted]')
      && entry[credential] === 'field' && entry.kept === 'useful',
    true,
    'FunctionProblem metadata must redact synthetic credentials while preserving non-secret fields',
  )
  const { [credential]: preservedKeyValue, ...scannedEntry } = entry
  const problemSerialized = JSON.stringify({
    ...body,
    metadata: [{ preservedKeyValue, ...scannedEntry }, ...body.metadata.slice(1)],
  })
  assert.equal(allCanaries.some(value => problemSerialized.includes(value)), false, 'FunctionProblem must redact synthetic credentials')
  assert.deepEqual([body.code, body.traceId, body.outcomeUnknown], ['application.ledger-refused', callId, true])
}
const { createFunctionInvoker } = await import(new URL('../node_modules/@registrystack/client/dist/core.js',
  pathToFileURL(process.argv[2] + '/')))
globalThis.location = { origin: 'https://app.example' }
const oversizedProblem = defineFunction('assess', (_request, ctx) => {
  assert.equal(ctx.connections.ledger.host, ledger.host)
  throw new FunctionProblem(422, 'application.ledger-refused', 'x'.repeat(4096))
})
const invoker = createFunctionInvoker({ assess: '/api/functions/assess' }, {
  maxResponseBytes: 128, fetch: () => oversizedProblem.handle(request(), host),
})
const uncertain = await invoker.attempt('assess')()
assert.deepEqual([uncertain.ok, uncertain.status, uncertain.outcomeUnknown, uncertain.problem], [false, 422, true, undefined])
const validation = defineFunction('assess', (_request, ctx) => {
  assert.equal(ctx.connections.ledger.host, ledger.host)
  throw new FunctionProblem(422, 'application.invalid', 'Check the input', { outcomeUnknown: false })
})
const invalid = await validation.handle(request(), host)
assert.equal(invalid.headers.get('registry-function-outcome'), 'not-written')
assert.equal((await invalid.json()).outcomeUnknown, false)
`, compiled)
})

test('the generated binding builds frozen PostgresConnection TLS fields, omits migration metadata, and scrubs password fields', t => {
  const { compile } = connectionPreviewProject(t)
  const compiled = compile()
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
globalThis.fetch = async () => new Response(null, { status: 204 })
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const user = ['fixture', 'user'].join(' @')
const password = ['fixture', 'pass'].join('@:/%')
const encodedPassword = encodeURIComponent(password)
const doubleEncodedPassword = encodeURIComponent(encodedPassword)
const testCaPem = '-----BEGIN CERTIFICATE-----\n' + Buffer.from('synthetic-ca-fixture').toString('base64') + '\n-----END CERTIFICATE-----\n'
const ipv4Host = [192, 0, 2, 10].join('.')
const ipv6Host = ['2001', 'db8', '', '1'].join(':')
const mainframe = { kind: 'tcp', host: 'mainframe.example', port: 3270 }
const baseLedger = {
  kind: 'postgres', host: 'connection-ledger', port: 15432, database: 'ledger_db', user, password,
}
const request = () => new Request('https://app.example/api/functions/assess', { headers: platformHeaders() })

const variants = [
  {
    label: 'dns-with-ca',
    tls: { serverName: 'ledger.example', ca: testCaPem },
    sslKeys: ['ca', 'checkServerIdentity', 'rejectUnauthorized', 'servername'],
    hasCa: true,
    servername: 'ledger.example',
    validCert: { subject: { CN: 'ledger.example' }, subjectaltname: 'DNS:ledger.example' },
    wrongCert: { subject: { CN: 'connection-ledger' }, subjectaltname: 'DNS:connection-ledger' },
  },
  {
    label: 'dns-default-roots',
    tls: { serverName: 'ledger.example' },
    sslKeys: ['checkServerIdentity', 'rejectUnauthorized', 'servername'],
    hasCa: false,
    servername: 'ledger.example',
    validCert: { subject: { CN: 'ledger.example' }, subjectaltname: 'DNS:ledger.example' },
    wrongCert: { subject: { CN: 'other.example' }, subjectaltname: 'DNS:other.example' },
  },
  {
    label: 'ipv4-with-ca',
    tls: { serverName: ipv4Host, ca: testCaPem },
    sslKeys: ['ca', 'checkServerIdentity', 'rejectUnauthorized'],
    hasCa: true,
    servername: undefined,
    validCert: { subject: {}, subjectaltname: 'IP Address:' + ipv4Host },
    wrongCert: { subject: { CN: 'connection-ledger' }, subjectaltname: 'DNS:connection-ledger' },
  },
  {
    label: 'ipv6-default-roots',
    tls: { serverName: ipv6Host },
    sslKeys: ['checkServerIdentity', 'rejectUnauthorized'],
    hasCa: false,
    servername: undefined,
    validCert: { subject: {}, subjectaltname: 'IP Address:' + ipv6Host },
    wrongCert: { subject: { CN: 'ledger.example' }, subjectaltname: 'DNS:ledger.example' },
  },
]

for (const variant of variants) {
  let sawCall = false
  const handler = defineFunction('assess', (_request, ctx) => {
    sawCall = true
    const pg = ctx.connections.ledger
    assert.ok(Object.isFrozen(ctx.connections), variant.label)
    assert.ok(Object.isFrozen(pg), variant.label)
    assert.ok(Object.isFrozen(pg.ssl), variant.label)
    assert.throws(() => { pg.host = 'other.example' }, TypeError, variant.label)
    assert.throws(() => { pg.ssl.rejectUnauthorized = false }, TypeError, variant.label)
    assert.deepEqual(Object.keys(pg).sort(), ['database', 'host', 'password', 'port', 'ssl', 'user'], variant.label)
    assert.equal('migrations' in pg, false, variant.label)
    assert.equal('migrations' in pg.ssl, false, variant.label)
    assert.equal('url' in pg, false, variant.label)
    assert.equal(pg.host, baseLedger.host, variant.label)
    assert.equal(pg.port, baseLedger.port, variant.label)
    assert.equal(pg.database, baseLedger.database, variant.label)
    assert.equal(pg.user, baseLedger.user, variant.label)
    assert.equal(pg.password === password, true, variant.label + ': postgres password mismatch')
    assert.deepEqual(Object.keys(pg.ssl).sort(), variant.sslKeys, variant.label)
    assert.equal(pg.ssl.rejectUnauthorized, true, variant.label)
    assert.equal(Object.hasOwn(pg.ssl, 'ca'), variant.hasCa, variant.label)
    if (variant.hasCa) assert.equal(pg.ssl.ca === testCaPem, true, variant.label + ': ca mismatch')
    assert.equal(Object.hasOwn(pg.ssl, 'servername'), variant.servername !== undefined, variant.label)
    assert.equal(pg.ssl.servername, variant.servername, variant.label)
    assert.equal(typeof pg.ssl.checkServerIdentity, 'function', variant.label)
    assert.equal(pg.ssl.checkServerIdentity('connection-ledger', variant.validCert), undefined, variant.label)
    assert.ok(pg.ssl.checkServerIdentity('connection-ledger', variant.wrongCert) instanceof Error, variant.label)
    assert.deepEqual(ctx.connections.mainframe, { host: mainframe.host, port: mainframe.port }, variant.label)
    return new Response(null, { status: 204 })
  })
  const answer = await handler.handle(request(), hostCall({
    connections: { ledger: { ...baseLedger, tls: variant.tls }, mainframe },
  }))
  assert.equal(answer.status, 204, variant.label)
  assert.equal(sawCall, true, variant.label)
}

// Migration metadata must never reach a function call even if attached to host input.
let sawMigrationCall = false
const migrationCheck = defineFunction('assess', (_request, ctx) => {
  sawMigrationCall = true
  assert.deepEqual(Object.keys(ctx.connections.ledger).sort(), ['database', 'host', 'password', 'port', 'ssl', 'user'])
  assert.equal('migrations' in ctx.connections.ledger, false)
  assert.equal('migrations' in ctx.connections.ledger.ssl, false)
  return new Response(null, { status: 204 })
})
const migrationAnswer = await migrationCheck.handle(request(), hostCall({
  connections: {
    ledger: { ...baseLedger, tls: { serverName: 'ledger.example' }, migrations: { directory: 'migrations/ledger', files: ['0001_init.sql'] } },
    mainframe,
  },
}))
if (migrationAnswer.status === 500) {
  assert.equal(sawMigrationCall, false)
  assert.equal((await migrationAnswer.json()).code, 'function.failed')
} else {
  assert.equal(migrationAnswer.status, 204)
  assert.equal(sawMigrationCall, true)
}

// Invalid HostConnection postgres shapes fail closed before invoking the handler.
let invalidCalls = 0
const invalidGuard = defineFunction('assess', () => {
  invalidCalls++
  return new Response(null, { status: 204 })
})
const authorUrl = 'postgresql://' + encodeURIComponent(user) + ':' + encodedPassword
  + '@' + baseLedger.host + ':' + baseLedger.port + '/' + encodeURIComponent(baseLedger.database)
for (const badLedger of [
  { kind: 'postgres', url: authorUrl },
  { ...baseLedger, host: '', tls: { serverName: 'ledger.example' } },
  { ...baseLedger, port: 0, tls: { serverName: 'ledger.example' } },
  { ...baseLedger, port: 65536, tls: { serverName: 'ledger.example' } },
  { ...baseLedger, database: '', tls: { serverName: 'ledger.example' } },
  { ...baseLedger, user: '', tls: { serverName: 'ledger.example' } },
  { ...baseLedger, password: '', tls: { serverName: 'ledger.example' } },
  { ...baseLedger },
  { ...baseLedger, tls: { serverName: '' } },
  { ...baseLedger, tls: { serverName: 'ledger.example', ca: 42 } },
]) {
  const answer = await invalidGuard.handle(request(), hostCall({ connections: { ledger: badLedger, mainframe } }))
  assert.equal(answer.status, 500)
  assert.equal((await answer.json()).code, 'function.failed')
}
assert.equal(invalidCalls, 0)

// Redaction scrubs the synthetic password field, encoded variants, and author-built URLs.
const redactionCanaries = [authorUrl, password, encodedPassword, doubleEncodedPassword]
const failing = defineFunction('assess', (_request, ctx) => {
  const pg = ctx.connections.ledger
  const builtUrl = 'postgresql://' + encodeURIComponent(pg.user) + ':' + encodeURIComponent(pg.password)
    + '@' + pg.host + ':' + pg.port + '/' + encodeURIComponent(pg.database)
  ctx.log.warn(pg.password)
  ctx.log.warn(encodedPassword)
  ctx.log.warn(doubleEncodedPassword)
  ctx.log.warn(builtUrl)
  throw new FunctionProblem(422, 'application.ledger-refused', 'Cannot open ' + builtUrl + ' (' + pg.password + ')', {
    metadata: [{ values: [pg.password, encodedPassword, doubleEncodedPassword], url: builtUrl }],
  })
})
const redactionHost = hostCall({
  connections: { ledger: { ...baseLedger, tls: { serverName: 'ledger.example', ca: testCaPem } }, mainframe },
  dev: { showErrors: true },
})
const redactedAnswer = await failing.handle(request(), redactionHost)
assert.equal(redactedAnswer.status, 422)
const redactedBody = await redactedAnswer.json()
const combined = JSON.stringify({ logs, redactedBody })
assert.equal(redactionCanaries.some(value => combined.includes(value)), false, 'diagnostics must redact postgres password variants and author-built URL')
`, compiled)
})

test('invalid or duplicate names and unsupported kinds are refused in function connection declarations', () => {
  for (const connections of [
    [{ name: 'Invalid', kind: 'tcp' }],
    [{ name: 'a'.repeat(31), kind: 'tcp' }],
    [{ name: 'ledger', kind: 'udp' }],
    [{ name: 'ledger', kind: 'postgres' }, { name: 'ledger', kind: 'postgres' }],
  ]) {
    assert.throws(() => generatePreviewFunctionBinding({
      registers: {}, functions: { renew: { page: true, products: {}, connections: connections as PreviewFunction['connections'] } },
    }), /connection/iu)
  }
})

function storePreviewProject(t: TestContext) {
  const project = previewProject(t)
  assert.equal(project.generate('--author-profile', 'licences=licence-holder').status, 0)
  const registers = { licences: { member: 'licences', kind: 'breg' } } as const
  const register = join(project.generated, 'service.licences.ts')
  const server = generateService({
    registers: { licences: { register: 'breg-project-0' } }, products: [],
  }, { entry: 'preview-server', registers: { licences: { source: register, import: './service.licences.js' } } })
  const functions: Record<string, PreviewFunction> = {
    tally: { page: true, products: {}, store: ['cursors', 'leases'] },
    peek: { page: true, products: {}, store: ['cursors'] },
    plain: { page: true, products: {} },
  }
  writeFileSync(join(project.generated, 'server.ts'), server + '\n' + generatePreviewFunctionBinding({ registers, functions }))
  return project
}

test('the generated binding hands each function only its listed store collections', t => {
  const { generated, compile } = storePreviewProject(t)
  const entry = join(generated, 'store-types.ts')
  writeFileSync(entry, [
    "import { defineFunction } from './server.js'",
    "import type { StoreCollection } from '@registrystack/client/functions'",
    "export const tally = defineFunction('tally', (_request, ctx) => {",
    "  const cursors: StoreCollection = ctx.store.cursors",
    "  const leases: StoreCollection = ctx.store.leases",
    "  // @ts-expect-error A function's store has only its listed collections.",
    "  void ctx.store.audit",
    "  void [cursors, leases]",
    "  return new Response(null, { status: 204 })",
    "})",
    "export const peek = defineFunction('peek', (_request, ctx) => {",
    "  void ctx.store.cursors",
    "  // @ts-expect-error This function does not list the leases collection.",
    "  void ctx.store.leases",
    "  return new Response(null, { status: 204 })",
    "})",
    "export const plain = defineFunction('plain', (_request, ctx) => {",
    "  // @ts-expect-error This function lists no collection.",
    "  void ctx.store.cursors",
    "  return new Response(null, { status: 204 })",
    "})",
    "",
  ].join('\n'))
  const compiled = compile(entry)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const entries = new Map()
let sequence = 0
let lose = false
const sent = []
const store = {
  async get(collection, key) { return entries.get(collection + '/' + key) ?? null },
  async put(collection, key, value, options) {
    sent.push(['put', collection, key])
    if (lose) throw new Error('The connection closed after the write was sent.')
    const stored = entries.get(collection + '/' + key)
    if (options.ifAbsent && stored !== undefined) return null
    if (options.ifVersion !== undefined && stored?.version !== options.ifVersion) return null
    const version = String(++sequence)
    entries.set(collection + '/' + key, { value, version })
    return version
  },
  async delete(collection, key, options) {
    sent.push(['delete', collection, key])
    const stored = entries.get(collection + '/' + key)
    if (stored === undefined || options.ifVersion !== undefined && stored.version !== options.ifVersion) return false
    return entries.delete(collection + '/' + key)
  },
  async list(collection) {
    return { entries: [...entries].filter(([name]) => name.startsWith(collection + '/'))
      .map(([name, stored]) => ({ key: name.slice(collection.length + 1), ...stored })) }
  },
}
const request = () => new Request('https://app.example/api/functions/tally', { headers: platformHeaders() })
const host = hostCall({ store })
const refusedAfter = async (name, body) => defineFunction(name, async (_request, ctx) => {
  await body(ctx)
  return Response.json({ code: 'conflict' }, { status: 409 })
}).handle(request(), host)

// A successful put makes the outcome of a later refusal unknown.
const written = await refusedAfter('tally', async ctx => {
  assert.equal(typeof await ctx.store.cursors.put('cursor', { at: 1 }), 'string')
})
assert.equal(written.status, 409)
assert.equal(written.headers.get('registry-function-outcome'), 'unknown')
assert.equal((await defineFunction('tally', async (_request, ctx) => {
  await ctx.store.leases.delete('missing')
  assert.equal(await ctx.store.cursors.delete('cursor'), true)
  return new Response(null, { status: 409 })
}).handle(request(), host)).headers.get('registry-function-outcome'), 'unknown')

// A failed condition, a read and a refused argument leave the outcome known.
await store.put('cursors', 'held', '1', {})
const unchanged = [
  async ctx => { assert.equal(await ctx.store.cursors.put('held', 2, { ifAbsent: true }), null) },
  async ctx => { assert.equal(await ctx.store.cursors.put('held', 2, { ifVersion: 'other' }), null) },
  async ctx => { assert.equal(await ctx.store.cursors.delete('held', { ifVersion: 'other' }), false) },
  async ctx => { assert.equal(await ctx.store.leases.delete('missing'), false) },
  async ctx => {
    assert.deepEqual(Object.keys(ctx.store), ['cursors', 'leases'])
    assert.equal((await ctx.store.cursors.get('held')).value, 1)
    assert.equal((await ctx.store.cursors.list()).entries.length, 1)
  },
  async ctx => {
    await assert.rejects(ctx.store.cursors.put('', 1), { name: 'StoreError', code: 'store.invalid-key' })
    await assert.rejects(ctx.store.cursors.put('k', 'x'.repeat(65_536)), { name: 'StoreError', code: 'store.too-large' })
    await assert.rejects(ctx.store.cursors.put('k', '\u0000'), { name: 'StoreError', code: 'store.invalid-value' })
    await assert.rejects(ctx.store.cursors.put('k', 1, { ifAbsent: true, ifVersion: '1' }), TypeError)
    await assert.rejects(ctx.store.cursors.delete('k', { ttl: 1 }), TypeError)
  },
]
const before = sent.length
for (const body of unchanged) {
  const answer = await refusedAfter('tally', body)
  assert.equal(answer.status, 409)
  assert.equal(answer.headers.get('registry-function-outcome'), null)
}
assert.equal(sent.length - before, 4)

// A write that was sent and not answered is unknown.
lose = true
const lost = await refusedAfter('tally', async ctx => {
  await assert.rejects(ctx.store.cursors.put('cursor', 2), { name: 'StoreError', code: 'store.unavailable' })
})
assert.equal(lost.headers.get('registry-function-outcome'), 'unknown')
lose = false

// Each function sees only the collections it lists.
const seen = []
const keys = (_request, ctx) => {
  assert.ok(Object.isFrozen(ctx.store))
  seen.push(Object.keys(ctx.store), ctx.store.leases)
  return new Response(null, { status: 204 })
}
assert.equal((await defineFunction('peek', keys).handle(request(), host)).status, 204)
assert.equal((await defineFunction('plain', keys).handle(request(), hostCall())).status, 204)
assert.deepEqual(seen, [['cursors'], undefined, [], undefined])

// A function that lists a collection fails when the host provides no store, and says so.
let ran = false
const missing = await defineFunction('tally', () => { ran = true; return new Response(null) }).handle(request(), hostCall())
assert.equal(missing.status, 500)
assert.equal((await missing.json()).code, 'function.failed')
assert.equal(ran, false)
assert.ok(logs.some(line => /provides no store/u.test(JSON.stringify(line))), JSON.stringify(logs))
`, compiled)
})

test('a function that lists a collection releases its pass once when the host provides no store', t => {
  const { compile } = storePreviewProject(t)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const releases = []
globalThis.fetch = async (url, init) => {
  const headers = new Headers(init.headers)
  releases.push([init.method, new URL(url).pathname, headers.get('authorization'), headers.get('registry-function-status')])
  return new Response(null, { status: 204 })
}
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
let ran = false
const answer = await defineFunction('tally', () => { ran = true; return new Response(null) })
  .handle(new Request('https://app.example/api/functions/tally', { headers: platformHeaders() }), hostCall())
assert.equal(answer.status, 500)
assert.equal((await answer.json()).code, 'function.failed')
await settle()
assert.equal(ran, false)
assert.deepEqual(releases, [['DELETE', '/registry-call-pass', 'Bearer ' + pass, '500']])
assert.ok(logs.some(line => /provides no store/u.test(JSON.stringify(line))), JSON.stringify(logs))
`, compile())
})

test('invalid or duplicate collection names are refused in function store declarations', () => {
  for (const store of [['Invalid'], ['a'.repeat(31)], ['cursors-'], ['cursors', 'cursors']]) {
    assert.throws(() => generatePreviewFunctionBinding({
      registers: {}, functions: { renew: { page: true, products: {}, store } },
    }), /collection/iu)
  }
})

test('the preview generator passes each function its listed store collections', t => {
  const { generate, generated } = previewProject(t)
  const accepted = generate('--preview-function', 'renew', '--preview-function', 'check',
    '--preview-function-store', 'renew=["cursors","leases"]')
  assert.equal(accepted.status, 0, accepted.stderr)
  const server = readFileSync(join(generated, 'server.ts'), 'utf8')
  assert.match(server, /"renew": \{[^\n]*"store":\["cursors","leases"\]/u)
  assert.match(server, /"check": \{[^\n]*"store":\[\]/u)
  for (const extra of [
    ['--preview-function-store', 'renew=cursors'],
    ['--preview-function-store', 'renew=[1]'],
    ['--preview-function-store', 'renew={"name":"cursors"}'],
    ['--preview-function-store', 'other=["cursors"]'],
    ['--preview-function-store', 'renew=["cursors"]', '--preview-function-store', 'renew=["leases"]'],
  ]) {
    const result = generate('--preview-function', 'renew', ...extra)
    assert.notEqual(result.status, 0, extra.join(' '))
    assert.match(result.stderr, /store collection names/u)
  }
  const invalid = generate('--preview-function', 'renew', '--preview-function-store', 'renew=["Bad"]')
  assert.notEqual(invalid.status, 0)
  assert.match(invalid.stderr, /invalid store collection name/u)
})

test('the preview generator reserves every connection-prefixed secret name', t => {
  const { generate } = previewProject(t)
  for (const name of ['connection-', 'connection-1foo', 'connection-foo', 'connection-' + 'a'.repeat(31)]) {
    const result = generate('--preview-function', 'renew', '--preview-function-secret', 'renew=' + name)
    assert.notEqual(result.status, 0, 'accepted reserved secret name ' + name)
    assert.match(result.stderr, /connection-/u)
  }
})

test('server-side Proposal intake keeps page and Function reads without a start helper', t => {
  const { generated, generateFrom, compile } = previewProject(t)
  const facility = fileURLToPath(new URL('../../../products/breg/generated/facility/generated/openapi.json', import.meta.url))
  const result = generateFrom(facility, '--preview-function', 'file-correction',
    '--preview-service-function', 'file-correction=licence-registry:breg')
  assert.equal(result.status, 0, result.stderr)
  const typed = join(generated, 'reader.ts')
  writeFileSync(typed, [
    'import { createRegistryClient } from "./service.js"',
    'import { createRegistryServerClient } from "./server.js"',
    'for (const client of [createRegistryClient(), createRegistryServerClient({ baseUrl: "https://app.example", token: () => "" })]) {',
    '  const reads = client.licences.proposalsAs("facility-correction-applier")',
    '  void reads.get("proposal-id")',
    '  // @ts-expect-error Proposal start belongs to the service Function.',
    '  void reads.start',
    '  // @ts-expect-error This preview requires explicit Proposal profile selection.',
    '  void client.licences.proposals',
    '  // @ts-expect-error This profile cannot read Proposals.',
    '  void client.licences.proposalsAs("facility-reader")',
    '}',
  ].join('\n'))
  runScript(String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const generated = pathToFileURL(process.argv[2] + '/')
globalThis.location = { origin: 'https://app.example' }
const calls = []
globalThis.fetch = async url => {
  calls.push(new URL(url))
  return Response.json({ items: [] })
}
const { createRegistryClient } = await import(new URL('service.js', generated))
const { createRegistryServerClient } = await import(new URL('server.js', generated))
for (const { licences } of [createRegistryClient(), createRegistryServerClient({
  baseUrl: 'https://app.example', token: () => 'fixture-token',
})]) {
  const reads = licences.proposalsAs('facility-correction-applier')
  assert.equal(typeof reads.get, 'function')
  assert.equal('start' in reads, false)
  assert.equal('proposals' in licences, false)
  assert.deepEqual(await reads.list(), { items: [], nextCursor: null })
  assert.throws(() => licences.proposalsAs('facility-reader'), TypeError)
}
assert.deepEqual(calls.map(url => [url.pathname, url.searchParams.get('accessProfile')]), [
  ['/registry/licence-registry/v1/proposals', 'facility-correction-applier'],
  ['/v1/proposals', 'facility-correction-applier'],
])
`, compile(typed))
})

test('preview generation splits page and function bindings and keeps request credentials out of handlers', t => {
  const { generated, generateFrom, generate, compile } = previewProject(t)
  const facility = fileURLToPath(new URL('../../../products/breg/generated/facility/generated/openapi.json', import.meta.url))
  const supported = generateFrom(facility, '--author-profile', 'licences=facility-correction-author')
  assert.equal(supported.status, 0, supported.stderr)
  const authoredPage = readFileSync(join(generated, 'service.ts'), 'utf8')
  assert.match(authoredPage, /facility-correction-author/u)
  const versionComment = (value: string) => `// Generated for Stack version ${value}, client version ${value}.`
  const versionCheck = (value: string) => `assertClientVersion(${JSON.stringify(value)})`
  assert.ok(authoredPage.includes(versionComment(version)))
  assert.ok(authoredPage.includes(versionCheck(version)))
  // Normalize release stamps so the fingerprint tracks the generated page across releases.
  const snapshot = authoredPage
    .replace(versionComment(version), versionComment('0.55.1'))
    .replace(versionCheck(version), versionCheck('0.55.1'))
  assert.equal(createHash('sha256').update(snapshot).digest('hex'),
    '1d60fbf3c32708d3ca332b49557a6868881975162f164b15b1611a94df7d2956')
  const refused = generateFrom(facility, '--author-profile', 'licences=facility-reader')
  assert.equal(refused.status, 1)
  assert.match(refused.stderr, /cannot start Proposals/u)
  for (const [flags, message] of [
    [['--preview-function', 'renew', '--preview-function', 'renew'], /duplicate preview function/iu],
    [['--preview-function', 'renew', '--preview-machine-function', 'renew'], /duplicate preview function/iu],
    [['--products', 'discovery'], /Unknown product discovery/u],
    [['--preview-function', 'renew=licence-registry'], /Write id=product:kind/u],
    [['--preview-function', 'renew=licence-registry:breg,licence-registry:breg'], /Write id=product:kind/u],
    [['--preview-machine-function', 'digest=licence-registry:breg'], /Invalid preview function ID/u],
    [['--preview-function', 'renew=other:breg'], /names an unknown breg project: other/u],
    [['--preview-function', 'renew=review:casework'], /declares a casework product. Generate the binding with that product/u],
    [['--products', 'casework', '--preview-function', 'a=review:casework', '--preview-function', 'b=queue:casework'],
      /serves one casework product, review, not queue/u],
  ] as const) {
    const result = generate(...flags)
    assert.equal(result.status, 1, flags.join(' '))
    assert.match(result.stderr, message)
  }
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew=licence-registry:breg',
    '--preview-function-secret', 'renew=sms-key', '--preview-function', 'register-business', '--preview-machine-function', 'digest')
  assert.equal(result.status, 0, result.stderr)
  const page = readFileSync(join(generated, 'service.ts'), 'utf8')
  assert.doesNotMatch(page, /server\.js|import .*node:|export function createRegistryServerClient/u)
  const server = readFileSync(join(generated, 'server.ts'), 'utf8')
  assert.doesNotMatch(server, /\/registry\/licence-registry/u)
  assert.match(server, /export function defineFunction/u)
  assert.doesNotMatch(server, /products\/casework/u)
  const paths = readFileSync(join(generated, 'routes.ts'), 'utf8')
  assert.match(paths, /"renew": "\/api\/functions\/renew"/u)
  assert.match(paths, /"register-business": "\/api\/functions\/register-business"/u)
  assert.doesNotMatch(paths, /digest/u)
  assert.match(paths, /export const functions = createFunctionInvoker\(functionPaths\)/u)

  // The handler's context offers a client per product the function declares, and asCaller only
  // to a function a person's page calls.
  const typed = join(generated, 'typed-handler.ts')
  writeFileSync(typed, [
    "import { defineFunction, type FunctionModule } from './server.js'",
    "export const typed: FunctionModule = defineFunction('renew', async (_request, ctx) => {",
    "  await ctx.asCaller.licences.list('licence', { accessProfile: 'licence-officer' })",
    "  if (ctx.caller.kind === 'person') return Response.json({ subject: ctx.caller.person.subject, at: ctx.deadline.toISOString() })",
    '  return Response.json({ role: ctx.caller.role, left: ctx.timeLeft() })',
    '})',
    "export const plain = defineFunction('register-business', async (_request, ctx) => {",
    '  // @ts-expect-error A function that declares no products has no product clients.',
    '  void ctx.asCaller.licences',
    '  return new Response(null, { status: 204 })',
    '})',
    "export const machine = defineFunction('digest', async (_request, ctx) => {",
    '  // @ts-expect-error A function only machines call does not act as its caller.',
    '  void ctx.asCaller',
    '  return Response.json({ version: ctx.version, basePath: ctx.basePath })',
    '})',
    '// @ts-expect-error service.yaml declares no such function.',
    "export const unknown = () => defineFunction('missing', async () => new Response(null))",
    '',
  ].join('\n'))
  const compiled = compile(typed)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const generated = pathToFileURL(process.argv[2] + '/')
const { functionHostAuthorizer, startFunctionHost } = await import(pathToFileURL(process.argv[3]))
globalThis.location = { origin: 'http://127.0.0.1:12345' }
const calls = []
const networkFetch = globalThis.fetch
globalThis.fetch = async (url, init = {}) => {
  calls.push([String(url), new Headers(init.headers), init.method ?? 'GET'])
  if (init.method === 'DELETE') return new Response(null, { status: 204 })
  return Response.json({ items: [], pageInfo: { nextCursor: null } })
}
const { createRegistryClient } = await import(new URL('service.js', generated))
const { defineFunction } = await import(new URL('server.js', generated))
const holderList = { accessProfile: 'licence-holder', where: { holderId: '00000000-0000-4000-8000-000000000001' } }
await createRegistryClient().licences.list('licence', holderList)
assert.equal(new URL(calls[0][0]).pathname, '/registry/licence-registry/v1/records/licences')
assert.equal(calls[0][1].get('authorization'), null)
assert.equal(calls[0][1].get('registry-client'), 'page')
assert.throws(() => defineFunction('missing', () => new Response(null)), /service.yaml declares no function "missing"/u)

// The handler gets the public request without credentials or the platform's headers, and
// a context the platform's headers and the host fill.
const seen = []
const renew = defineFunction('renew', async (request, ctx) => {
  seen.push({ request, ctx, body: await request.json() })
  await ctx.asCaller.licences.list('licence', holderList)
  ctx.log.info('first line\nsecond line')
  return Response.json({ ok: true }, { headers: {
    'registry-call-id': 'f'.repeat(32), 'registry-session-answer': '1', 'keep-alive': 'timeout=5', connection: 'x-hop',
    'x-hop': 'gone', 'set-cookie': 'renew=1; Path=/api/functions/renew; HttpOnly; Secure; SameSite=Strict',
  } })
})
assert.equal(renew.name, 'renew')
const started = Date.now()
const answer = await renew.handle(new Request('http://127.0.0.1:8080/api/functions/renew/sub?profile=x', {
  method: 'POST', body: '{"licenceId":"l-1"}',
  headers: {
    ...platformHeaders(), 'content-type': 'application/json', 'user-agent': 'synthetic-agent', cookie: 'ReGiStRy-SeSsIoN=browser',
    authorization: 'Bearer browser', 'proxy-authorization': 'Basic cHJveHk6cHJveHk=', 'x-envoy-original-path': '/x',
    'registry-source-profile': 'forged', 'Registry-Call-Run-Id': 'forged', te: 'trailers', connection: 'x-hop', 'x-hop': 'gone',
    'idempotency-key': 'page-key', traceparent: '00-' + callId + '-00f067aa0ba902b7-01',
  },
}), hostCall({ secrets: { 'sms-key': 'renew-secret' } }))
const [{ request, ctx, body }] = seen
assert.equal(request.url, 'http://127.0.0.1:8080/api/functions/renew/sub?profile=x')
assert.deepEqual(body, { licenceId: 'l-1' })
assert.deepEqual([...request.headers.keys()].sort(), ['content-type', 'idempotency-key', 'traceparent', 'user-agent'])
assert.equal(request.headers.get('user-agent'), 'synthetic-agent')
assert.equal(request.headers.get('idempotency-key'), 'page-key')
assert.deepEqual(Object.keys(ctx).sort(), ['afterResponse', 'asCaller', 'basePath', 'callId', 'caller', 'chosenParty', 'connections', 'deadline',
  'idempotencyKey', 'log', 'secrets', 'signal', 'store', 'timeLeft', 'version'])
assert.deepEqual(ctx.caller, person)
assert.throws(() => ctx.chosenParty(), { name: 'FunctionProblem', code: 'function.party-unknown' })
assert.ok(Object.isFrozen(ctx) && Object.isFrozen(ctx.caller) && Object.isFrozen(ctx.caller.person.claims))
assert.deepEqual(ctx.secrets, { 'sms-key': 'renew-secret' })
assert.ok(ctx.deadline instanceof Date && Math.abs(ctx.deadline.getTime() - started - 10_000) < 1_000)
assert.ok(ctx.timeLeft() > 8_000 && ctx.timeLeft() <= 10_000)
assert.deepEqual([ctx.callId, ctx.basePath, ctx.version], [callId, '/api/functions/renew', 'bbbbbbbbbbbb'])
// The answer keeps the function's own headers and cookies, and gets the call's ID and safe defaults.
assert.equal(answer.status, 200)
assert.deepEqual([...answer.headers].sort(), [
  ['cache-control', 'private, no-store'], ['content-type', 'application/json'], ['registry-call-id', callId],
  ['set-cookie', 'renew=1; Path=/api/functions/renew; HttpOnly; Secure; SameSite=Strict'],
  ['x-content-type-options', 'nosniff'],
])
assert.deepEqual(await answer.json(), { ok: true })
await settle()
// Each product call goes to the internal door with the call's credential and the binding's door
// headers, and the call ends once its answer is sent.
const [[productUrl, productHeaders], [releaseUrl, releaseHeaders, releaseMethod]] = calls.slice(1)
assert.equal(new URL(productUrl).origin + new URL(productUrl).pathname,
  'http://127.0.0.1:54321/products/licence-registry/v1/records/licences')
assert.equal(new URL(productUrl).searchParams.get('accessProfile'), 'licence-holder')
assert.deepEqual(['authorization', 'registry-function-authority', 'registry-declaration-digest', 'registry-bundle-digest']
  .map(name => productHeaders.get(name)), ['Bearer ' + pass, 'caller', 'd'.repeat(64), 'b'.repeat(64)])
assert.deepEqual([releaseMethod, releaseUrl, releaseHeaders.get('authorization'), releaseHeaders.get('registry-bundle-digest'),
  releaseHeaders.get('registry-function-status')], ['DELETE', 'http://127.0.0.1:54321/registry-call-pass', 'Bearer ' + pass,
  'b'.repeat(64), '200'])
assert.equal(calls.length, 3)
assert.deepEqual(logs, [
  { level: 'info', function: 'renew', callId, message: 'first line' },
  { level: 'info', function: 'renew', callId, message: 'second line' },
])
logs.length = 0

// A function's own cache policy stands.
const cached = defineFunction('register-business', () => new Response('x', { headers: { 'cache-control': 'max-age=60' } }))
const cachedAnswer = await cached.handle(new Request('http://127.0.0.1:8080/api/functions/register-business', {
  headers: platformHeaders(),
}), hostCall())
assert.equal(cachedAnswer.headers.get('cache-control'), 'max-age=60')
assert.equal(await cachedAnswer.text(), 'x')
await settle()
const beforeRefusals = calls.length

// The binding runs nothing without the platform's call headers, and answers a problem.
const untouched = defineFunction('renew', () => { throw new Error('ran') })
for (const headers of [
  { 'registry-call-id': undefined }, { 'registry-call-id': 'call-1' }, { 'registry-call-id': callId.toUpperCase() },
  { 'registry-call-timeout': undefined }, { 'registry-call-timeout': 'soon' }, { 'registry-call-timeout': '-1' },
  { 'registry-call-caller': undefined }, { 'registry-call-caller': 'page' }, { 'registry-call-caller': encode('not json') },
  { 'registry-call-caller': encode({ ...person, roles: ['holder'] }) },
  { 'registry-call-caller': encode({ ...person, person: { ...person.person, claims: [] } }) },
  { 'registry-call-caller': encode({ ...person, person: { ...person.person, subject: 'a\nb' } }) },
  { 'registry-call-caller': encode({ kind: 'person', via: 'page', person: { subject: 's', issuer: 'i', signInKind: 'k' } }) },
  { 'registry-call-pass': undefined }, { 'registry-call-pass': 'a,b' }, { 'registry-call-pass': 'rcp_' + 'A'.repeat(43) },
]) {
  const refused = await untouched.handle(new Request('http://127.0.0.1:8080/api/functions/renew', {
    headers: platformHeaders(headers),
  }), hostCall())
  assert.equal(refused.status, 500, JSON.stringify(headers))
  assert.equal(refused.headers.get('content-type'), 'application/problem+json')
  const problem = await refused.json()
  assert.deepEqual([problem.code, problem.outcomeUnknown], ['function.failed', false])
  const sentId = 'registry-call-id' in headers ? headers['registry-call-id'] : callId
  assert.equal(problem.traceId, /^[0-9a-f]{32}$/u.test(sentId ?? '') ? sentId : undefined)
}
assert.equal(logs.length, 16)
assert.ok(logs.every(line => line.level === 'error' && /call headers/u.test(line.message)))
logs.length = 0
assert.equal(calls.length, beforeRefusals)

// A host that will not start a call answers for the binding.
const notStarted = renew.notStarted(new Request('http://127.0.0.1:8080/api/functions/renew', { headers: platformHeaders() }))
assert.deepEqual([notStarted.status, notStarted.headers.get('retry-after'), notStarted.headers.get('registry-call-id')],
  [503, '1', callId])
assert.deepEqual(await notStarted.json(), {
  type: 'https://id.registrystack.org/problems/registry-platform/function/not-started', title: 'Function not started',
  status: 503, code: 'function.not-started', detail: 'The function did not start this call. Try again.', traceId: callId,
  outcomeUnknown: false,
})

// A handler that fails answers 500, naming the error only under rstack dev.
const failing = defineFunction('renew', () => { throw new Error('synthetic failure') })
const failed = await (await failing.handle(new Request('http://127.0.0.1:8080/api/functions/renew', { headers: platformHeaders() }),
  hostCall())).json()
assert.deepEqual([failed.code, failed.detail, failed.stack, failed.outcomeUnknown], ['function.failed', 'The function failed.', undefined, false])
const shown = await (await failing.handle(new Request('http://127.0.0.1:8080/api/functions/renew', { headers: platformHeaders() }),
  hostCall({ dev: { showErrors: true } }))).json()
assert.equal(shown.detail, 'synthetic failure')
assert.match(shown.stack, /synthetic failure/u)
assert.deepEqual(logs.map(line => line.message), ['The function failed.', 'The function failed: synthetic failure'])
logs.length = 0
const badDoor = await renew.handle(new Request('http://127.0.0.1:8080/api/functions/renew', { headers: platformHeaders() }),
  hostCall({ productsUrl: 'http://127.0.0.1:54321' }))
assert.equal(badDoor.status, 500)
assert.equal(logs[0].message, "The host's productsUrl is invalid.")
logs.length = 0

// A service's call has no person, so asCaller has nobody to act as, and nothing is released.
await settle()
const before = calls.length
const served = []
const asService = defineFunction('renew', (_request, ctx) => {
  served.push(ctx.caller)
  assert.throws(() => ctx.asCaller.licences, /A machine call has no person for asCaller to act as/u)
  return new Response(null, { status: 204 })
})
assert.equal((await asService.handle(new Request('http://127.0.0.1:8080/api/functions/renew', {
  headers: platformHeaders({ 'registry-call-pass': undefined, 'registry-call-caller': encode(machineCaller) }),
}), hostCall())).status, 204)
await settle()
assert.deepEqual(served, [machineCaller])
assert.equal(calls.length, before)
const machine = defineFunction('digest', (_request, ctx) => Response.json(Object.keys(ctx).includes('asCaller')))
assert.equal(await (await machine.handle(new Request('http://127.0.0.1:8080/api/functions/digest', {
  headers: platformHeaders({ 'registry-call-pass': undefined, 'registry-call-caller': encode(machineCaller) }),
}), hostCall())).json(), false)

// The same binding behind the preview's private function host.
const hostKey = 'synthetic-run-function-host-key-0123456789'
const hostLogs = []
const hosted = []
const hostedRenew = defineFunction('renew', async (request, ctx) => {
  hosted.push([request.url, request.method, ctx.caller.kind, request.headers.get('x-registry-preview-function')])
  return new Response(null, { status: 204 })
})
const server = await startFunctionHost(new Map([['renew', request => hostedRenew.handle(request, hostCall())]]), {
  authorize: functionHostAuthorizer(hostKey), machineOnly: new Set(), machineFunctions: new Set(['renew']),
  log: message => hostLogs.push(message),
})
try {
  const gateway = await networkFetch(server.origin + '/functions/renew/sub?x=1', {
    method: 'PUT', body: '{}',
    headers: { ...platformHeaders(), 'x-registry-preview-function': hostKey, 'x-registry-preview-origin': 'http://127.0.0.1:12345' },
  })
  assert.deepEqual([gateway.status, gateway.headers.get('registry-call-id')], [204, callId])
  const directCall = await networkFetch(server.origin + '/functions/renew', {
    method: 'POST', body: '{}', headers: { authorization: 'Bearer ' + hostKey, ...platformHeaders() },
  })
  assert.equal(directCall.status, 401)
} finally {
  await server.close()
}
assert.deepEqual(hosted.map(([url, method, kind, key]) => [new URL(url).origin === 'http://127.0.0.1:12345' ? 'public' : new URL(url).origin,
  new URL(url).pathname + new URL(url).search, method, kind, key]), [
  ['public', '/api/functions/renew/sub?x=1', 'PUT', 'person', null],
])
assert.deepEqual(hostLogs, [])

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

test('a machine function has only its declared service clients', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-machine-function', 'digest',
    '--preview-service-function', 'digest=licence-registry:breg')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const calls = []
globalThis.fetch = async (url, init) => {
  if (init.method === 'DELETE') return new Response(null, { status: 204 })
  calls.push([String(url), new Headers(init.headers).get('registry-function-authority')])
  return Response.json({ items: [], pageInfo: { nextCursor: null } })
}
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const digest = defineFunction('digest', async (_request, ctx) => {
  assert.ok(!('asCaller' in ctx))
  await ctx.asService.licences.list('licence', { accessProfile: 'licence-officer' })
  return Response.json(ctx.caller)
})
const answer = await digest.handle(new Request('http://127.0.0.1:8080/api/functions/digest', {
  headers: platformHeaders({ 'registry-call-caller': encode(machineCaller) }),
}), hostCall())
assert.equal(answer.status, 200)
assert.deepEqual(await answer.json(), machineCaller)
assert.deepEqual(calls.map(([url, authority]) => [new URL(url).pathname, authority]),
  [['/products/licence-registry/v1/records/licences', 'service']])
`, compiled)
})

test('an inline webhook call gets its event, a Date receipt and keys from the event, never from the provider', t => {
  const { generate, compile, generated } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--products', 'notifications',
    '--preview-machine-function', 'paid', '--preview-service-function', 'paid=notifications:notifications')
  assert.equal(result.status, 0, result.stderr)
  const typed = join(generated, 'typed-webhook-handler.ts')
  writeFileSync(typed, [
    "import { defineFunction } from '@registrystack/client/functions'",
    "export default defineFunction('paid', (_request, ctx) => {",
    '  const webhook: { readonly eventId: string; readonly receivedAt: Date; readonly delivery: "inline" } | undefined = ctx.webhook',
    '  return Response.json({ at: webhook?.receivedAt.getTime() })',
    '})',
  ].join('\n'))
  const compiled = compile(typed)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
const sent = []
const released = []
let productStatus = 202
const receipt = { id: '00000000-0000-4000-8000-000000000001', status: 'queued', links: { cancel: '/cancel', self: '/message' } }
const body = { senderProfile: 'notifier', to: { email: 'holder@example.test' }, content: { text: 'Payment received' } }
const digest = (who, key, ...parts) => createHash('sha256')
  .update(['registry-function-key/v1', 'licensing', 'paid', who, key, ...parts].map(part => Buffer.byteLength(String(part)) + ':' + part).join(''))
  .digest('hex')
globalThis.fetch = async (url, init) => {
  if (new URL(url).pathname === '/registry-call-pass') {
    const headers = new Headers(init.headers)
    released.push([init.method, headers.get('authorization'), headers.get('registry-function-status')])
    return new Response(null, { status: 204 })
  }
  sent.push(new Headers(init.headers).get('idempotency-key')?.replace(/^"|"$/gu, '') ?? null)
  return productStatus === 202 ? Response.json(receipt, { status: 202 }) : new Response(null, { status: productStatus })
}
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
let ran = 0
const paid = defineFunction('paid', async (request, ctx) => {
  ran++
  await ctx.asService.notifications.call('submitMessage', { body })
  const { webhook } = ctx
  return Response.json({
    caller: ctx.caller, secrets: Object.keys(ctx.secrets), explicit: ctx.idempotencyKey('settle', 7),
    headers: [...request.headers.keys()].sort(), frozen: webhook === undefined || Object.isFrozen(webhook),
    webhook: webhook && { ...webhook, receivedAt: webhook.receivedAt instanceof Date && webhook.receivedAt.toISOString() },
  })
})
const webhookCaller = { kind: 'service', via: 'webhook', role: null, clientId: 'webhook' }
const receivedAt = '2026-12-16T10:11:12.345Z'
const delivery = (eventId, overrides = {}) => ({
  'registry-call-caller': encode(webhookCaller), 'registry-call-key': 'webhook:' + eventId,
  'registry-call-webhook-event': eventId, 'registry-call-webhook-received-at': receivedAt,
  'idempotency-key': 'provider-key', 'webhook-id': eventId, 'webhook-timestamp': '1797415872',
  'webhook-signature': 'v1,c3ludGhldGlj', 'content-type': 'application/json', ...overrides,
})
const call = (headers, id = callId) => paid.handle(new Request('http://127.0.0.1/api/functions/paid', {
  method: 'POST', body: '{}', headers: platformHeaders({ 'registry-call-id': id, ...headers }),
}), hostCall({ secrets: { 'payment-webhook': 'synthetic-verification-secret' } }))
const who = JSON.stringify(['service', 'webhook', 'webhook', null])
const answer = async (headers, id) => {
  const response = await call(headers, id)
  assert.equal(response.status, 200)
  return { ...(await response.json()), auto: sent.splice(0) }
}
const first = await answer(delivery('evt_1'))
assert.deepEqual(first, {
  caller: webhookCaller, secrets: [], explicit: digest(who, 'webhook:evt_1', 'settle', 7),
  headers: ['content-type', 'idempotency-key', 'webhook-id', 'webhook-signature', 'webhook-timestamp'],
  frozen: true, webhook: { eventId: 'evt_1', receivedAt, delivery: 'inline' },
  auto: [digest(who, 'webhook:evt_1', 'auto', 'submitMessage', 0)],
})
const repeat = await answer(delivery('evt_1', { 'idempotency-key': 'other-provider-key' }), 'f'.repeat(32))
assert.equal(repeat.explicit, first.explicit)
assert.deepEqual(repeat.auto, first.auto)
const other = await answer(delivery('evt_2'))
assert.notEqual(other.explicit, first.explicit)
assert.notDeepEqual(other.auto, first.auto)
const machine = await answer({ ...delivery('evt_1'), 'registry-call-caller': encode({ ...webhookCaller, via: 'machine' }),
  'idempotency-key': 'request-key' })
assert.equal(machine.webhook, undefined)
assert.equal(machine.explicit, digest(JSON.stringify(['service', 'machine', 'webhook', null]), 'request-key', 'settle', 7))
ran = 0
released.splice(0)
// Malformed webhook metadata ends a valid pass once, as a missing store does, and a call without a pass releases nothing.
const refused = []
const malformed = [
  delivery('evt_1', { 'registry-call-key': undefined }),
  delivery('evt_1', { 'registry-call-webhook-event': undefined }),
  delivery('evt_1', { 'registry-call-webhook-received-at': undefined }),
  delivery('evt_1', { 'registry-call-key': 'webhook:evt_2' }),
  delivery('evt_1', { 'registry-call-key': 'evt_1' }),
  delivery('evt_é'),
  delivery('x'.repeat(257)),
  delivery('evt_1', { 'registry-call-webhook-received-at': '2026-12-16T10:11:12Z' }),
  delivery('evt_1', { 'registry-call-webhook-received-at': '2026-12-16T10:11:12.345+00:00' }),
  delivery('evt_1', { 'registry-call-webhook-received-at': '2026-02-30T10:11:12.345Z' }),
]
for (const withPass of [true, false]) for (const headers of malformed) {
  const response = await call(withPass ? headers : { ...headers, 'registry-call-pass': undefined })
  refused.push([response.status, (await response.json()).code, released.splice(0)])
}
await settle()
assert.equal(ran, 0)
assert.deepEqual(released, [])
assert.deepEqual(refused, [
  ...Array(10).fill([500, 'function.failed', [['DELETE', 'Bearer ' + pass, '500']]]),
  ...Array(10).fill([500, 'function.failed', []]),
])
productStatus = 502
const failed = await call(delivery('evt_3'))
assert.equal(failed.status, 503)
assert.equal(failed.headers.get('retry-after'), '1')
assert.equal((await failed.json()).code, 'function.upstream-failed')
`, compiled)
})

test('the package handler has the generated names and only the declared secrets', t => {
  const { generate, compile, generated } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew',
    '--preview-function-secret', 'renew=sms-key')
  assert.equal(result.status, 0, result.stderr)
  const typed = join(generated, 'typed-public-handler.ts')
  writeFileSync(typed, [
    "import { defineFunction } from '@registrystack/client/functions'",
    "import { fakeContext } from '@registrystack/client/functions/testing'",
    "export default defineFunction('renew', (_request, ctx) => {",
    "  const key: string = ctx.secrets['sms-key']",
    "  // @ts-expect-error This function declares only sms-key.",
    "  void ctx.secrets['other-key']",
    "  return Response.json({ key, names: Object.keys(ctx.secrets) })",
    '})',
    '// @ts-expect-error This service does not declare another function.',
    "export const unknown = () => defineFunction('other', () => new Response(null))",
    "export const authored = fakeContext('renew', { secrets: { 'sms-key': 'synthetic' } })",
  ].join('\n'))
  const compiled = compile(typed)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const output = pathToFileURL(process.argv[2] + '/')
globalThis.fetch = async () => new Response(null, { status: 204 })
await import(new URL('server.js', output))
const { default: renew } = await import(new URL('typed-public-handler.js', output))
const answer = await renew.handle(new Request('http://127.0.0.1/api/functions/renew', { headers: platformHeaders() }),
  hostCall({ secrets: { 'sms-key': 'synthetic', 'other-key': 'synthetic-extra' } }))
assert.equal(answer.status, 200)
assert.deepEqual(await answer.json(), { key: 'synthetic', names: ['sms-key'] })
`, compiled)
})

test('function keys bind the caller and operation and fall back only for a page call', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--products', 'notifications',
    '--preview-function', 'renew=notifications:notifications', '--preview-service-function', 'renew=notifications:notifications')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
const sent = []
const receipt = { id: '00000000-0000-4000-8000-000000000001', status: 'queued', links: { cancel: '/cancel', self: '/message' } }
const body = { senderProfile: 'notifier', to: { email: 'holder@example.test' }, content: { text: 'Application received' } }
const digest = (who, key, ...parts) => createHash('sha256')
  .update(['registry-function-key/v1', 'licensing', 'renew', who, key, ...parts].map(part => Buffer.byteLength(String(part)) + ':' + part).join(''))
  .digest('hex')
const personKey = JSON.stringify(['person', 'https://issuer.example', 'holder-subject'])
globalThis.fetch = async (url, init) => {
  if (new URL(url).pathname === '/registry-call-pass') return new Response(null, { status: 204 })
  const key = new Headers(init.headers).get('idempotency-key')
  sent.push(key?.replace(/^"|"$/gu, '') ?? null)
  return Response.json(receipt, { status: 202 })
}
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const renew = defineFunction('renew', async (request, ctx) => {
  const client = ctx.asService.notifications
  const submit = idempotencyKey => client.call('submitMessage', { body, idempotencyKey })
  const explicit = ctx.idempotencyKey('renew:é', '雪', 7, '')
  await submit()
  await submit('already-chosen')
  await submit('random')
  await submit()
  return Response.json({ explicit, requestKey: request.headers.get('idempotency-key') })
})
const call = (caller, key) => renew.handle(new Request('http://127.0.0.1/api/functions/renew', {
  headers: platformHeaders({ 'registry-call-caller': encode(caller), 'idempotency-key': key }),
}), hostCall())
const first = await call(person, 'request-key')
assert.equal(first.status, 200)
assert.deepEqual(await first.json(), {
  explicit: 'dda2fd0f872cd48091361b374c9cb1e6e2fb8dd7bb6da91292e7261eed10533f', requestKey: 'request-key',
})
const observed = () => {
  const [a, b, random, d] = sent.splice(0)
  assert.match(random, /^[0-9a-f-]{36}$/u)
  return [a, b, d]
}
assert.deepEqual(observed(), [digest(personKey, 'request-key', 'auto', 'submitMessage', 0),
  'already-chosen', digest(personKey, 'request-key', 'auto', 'submitMessage', 3)])
const replay = await call(person, 'request-key')
await replay.text()
assert.deepEqual(observed(), [digest(personKey, 'request-key', 'auto', 'submitMessage', 0),
  'already-chosen', digest(personKey, 'request-key', 'auto', 'submitMessage', 3)])
const without = await call(person, undefined)
assert.equal(without.status, 200)
await without.text()
assert.deepEqual(observed(), [digest(personKey, callId, 'auto', 'submitMessage', 0),
  'already-chosen', digest(personKey, callId, 'auto', 'submitMessage', 3)])
assert.equal(logs.filter(line => /retries.*not deduplicated/iu.test(line.message)).length, 1)
const noServiceKey = await call(machineCaller, undefined)
assert.equal(noServiceKey.status, 500)
assert.equal(sent.length, 0)
for (const role of [null, 'reader']) {
  const who = JSON.stringify(['service', machineCaller.via, machineCaller.clientId, role])
  const response = await call({ ...machineCaller, role }, 'request-key')
  assert.equal(response.status, 200)
  assert.equal((await response.json()).explicit, digest(who, 'request-key', 'renew:é', '雪', 7, ''))
  assert.equal(observed()[0], digest(who, 'request-key', 'auto', 'submitMessage', 0))
}
const callers = [
  { ...machineCaller, role: 'reader', clientId: 'batch-one' },
  { ...machineCaller, role: 'reader', clientId: 'batch-two' },
  machineCaller,
  { ...machineCaller, clientId: 'batch-two' },
  { ...machineCaller, via: 'robot' },
  { ...person, person: { ...person.person, issuer: 'https://issuer.example/tenant:a', subject: 'b' } },
  { ...person, person: { ...person.person, issuer: 'https://issuer.example/tenant', subject: 'a:b' } },
]
const keys = []
for (const caller of callers) {
  const response = await call(caller, 'shared-request-key')
  assert.equal(response.status, 200)
  await response.json()
  keys.push(observed()[0])
}
assert.equal(new Set(keys).size, callers.length)
const keyFailures = []
for (const [callKey, idempotencyKey] of [[undefined, undefined], ['request-key', 'invalid\nkey']]) {
  const submitOnly = defineFunction('renew', async (_request, ctx) => {
    await ctx.asService.notifications.call('submitMessage', { body, idempotencyKey })
    return new Response(null, { status: 204 })
  })
  const answer = await submitOnly.handle(new Request('http://127.0.0.1/api/functions/renew', {
    headers: platformHeaders({ 'registry-call-caller': encode(machineCaller), 'idempotency-key': callKey }),
  }), hostCall())
  const problem = answer.body === null ? undefined : await answer.json()
  keyFailures.push([answer.status, problem?.code, problem?.outcomeUnknown])
}
assert.deepEqual(keyFailures, [[500, 'function.failed', false], [500, 'function.failed', false]])
assert.equal(sent.length, 0)
`, compiled)
})

test('a marked service swap rate limit becomes a function problem based on dispatched writes', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--products', 'notifications',
    '--preview-function', 'renew=notifications:notifications', '--preview-service-function', 'renew=notifications:notifications')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  runScript(callFixtures + pageSessionFixture + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { pathToFileURL } from 'node:url'
const receipt = { id: '00000000-0000-4000-8000-000000000001', status: 'queued', links: { cancel: '/cancel', self: '/message' } }
const nativeFetch = globalThis.fetch
let marked = true
let liveGateway = false
globalThis.fetch = async (input, init) => {
  if (liveGateway) return nativeFetch(input, init)
  const url = new URL(input instanceof Request ? input.url : input)
  if (url.pathname === '/registry-call-pass') return new Response(null, { status: 204 })
  if (url.hostname === 'outbound.example') {
    peerDispatch(init?.method ?? (input instanceof Request ? input.method : 'GET'))
    return new Response(null, { status: 204 })
  }
  const headers = new Headers(init.headers)
  if (headers.get('registry-function-authority') === 'caller') {
    assert.equal(init.method, 'POST')
    if (url.pathname.startsWith('/products/notifications/v1/provider-callbacks/')) {
      assert.equal(headers.has('idempotency-key'), false)
      return new Response(null, { status: 204 })
    }
    assert.ok(headers.has('idempotency-key'))
    return Response.json(receipt, { status: url.pathname.endsWith('/receipt') ? 200 : 202 })
  }
  assert.equal(init.method, 'POST')
  assert.ok(headers.has('idempotency-key'))
  return Response.json({ status: 429, code: 'session.rate-limited',
    type: 'https://id.registrystack.org/problems/registry-platform/session/rate-limited' }, { status: 429, headers: {
    'content-type': 'application/problem+json', 'retry-after': '13', ...(marked ? { 'registry-session-answer': '1' } : {}),
  } })
}
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const message = { idempotencyKey: 'test-key', body: {
  senderProfile: 'notifier', to: { email: 'holder@example.test' }, content: { text: 'Application received' },
} }
const submit = client => client.call('submitMessage', message)
const module = defineFunction('renew', async (request, ctx) => {
  const kind = new URL(request.url).searchParams.get('write')
  if (kind === 'keyed') await submit(ctx.asCaller.notifications)
  if (kind === 'unkeyed') await ctx.asCaller.notifications.call('receiveProviderCallback', {
    path: { providerId: 'example' }, contentType: 'application/json', body: {},
  })
  if (kind === 'receipt') await ctx.asCaller.notifications.call('readMessageReceipt', message)
  if (kind === 'outbound') await fetch(new Request('https://outbound.example/', { method: 'POST' }))
  if (kind === 'read') await fetch('https://outbound.example/')
  // Even an author who catches the transport's error gets the binding's answer.
  await assert.rejects(submit(ctx.asService.notifications))
  return new Response(null, { status: 204 })
})
const call = write => module.handle(new Request('http://127.0.0.1:8080/api/functions/renew?write=' + write, {
  headers: platformHeaders(),
}), hostCall())
for (const [write, status, outcomeUnknown] of [['none', 429, false], ['read', 429, false], ['receipt', 429, false],
  ['keyed', 503, true], ['unkeyed', 503, true], ['outbound', 503, true]]) {
  const answer = await call(write)
  if (answer.status === 500) assert.fail(JSON.stringify(logs))
  assert.equal(answer.status, status, write)
  assert.deepEqual([answer.headers.get('retry-after'), answer.headers.get('registry-call-id'),
    answer.headers.get('content-type'), answer.headers.get('cache-control'), answer.headers.get('registry-session-answer')],
  ['13', callId, 'application/problem+json', 'private, no-store', null])
  const body = await answer.json()
  assert.deepEqual([body.code, body.traceId, body.outcomeUnknown], ['function.rate-limited', callId, outcomeUnknown])
}
marked = false
assert.equal((await call('none')).status, 204)

liveGateway = true
const preview = pathToFileURL(process.argv[3] + '/')
const { createCallPasses, startCallListener } = await import(new URL('call-pass.mjs', preview))
const { startPreviewGateway } = await import(new URL('gateway.mjs', preview))
const { startFunctionHost, functionHostAuthorizer } = await import(new URL('host.mjs', preview))
await writeFile(new URL('index.html', pathToFileURL(process.argv[2] + '/')), '<p>Preview</p>')
const reached = []
const product = createServer(async (request, answer) => {
  for await (const _chunk of request) { /* Drain the request before answering. */ }
  reached.push([request.method, request.headers.authorization])
  answer.writeHead(202, { 'content-type': 'application/json' }).end(JSON.stringify(receipt))
})
product.listen(0, '127.0.0.1')
await once(product, 'listening')
const origin = 'http://127.0.0.1:' + product.address().port
const passes = createCallPasses()
const listener = await startCallListener({ passes, log() {} })
const functionKey = crypto.randomUUID()
const atDoor = Promise.withResolvers()
const allowRelay = Promise.withResolvers()
// Session allows the person one service swap a minute: it holds the first at
// the door, then answers each later swap with its marked rate-limit refusal.
let serviceSwaps = 0
const sessionProducts = { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' }, notifications: { origin, kind: 'notifications' } }
const session = await pageSession(preview, {
  passes, sessionProducts, serviceProducts: { notifications: { origin, kind: 'notifications' } },
  functionProducts: { renew: ['notifications'] },
  functionServiceProducts: { renew: { role: 'writer', products: ['notifications'] } },
  async swap(authority) {
    if (authority === 'caller') return 'Bearer synthetic-page'
    serviceSwaps += 1
    if (serviceSwaps > 1) return sessionAnswer(429, 'rate-limited', { 'retry-after': '60' })
    atDoor.resolve()
    await allowRelay.promise
    return 'Bearer synthetic-service'
  },
})
const seed = defineFunction('renew', async (_request, ctx) => {
  await submit(ctx.asService.notifications)
  return new Response(null, { status: 204 })
})
let handler = seed
const host = await startFunctionHost(new Map([['renew', request => handler.handle(request, hostCall({
  productsUrl: new URL(listener.origin).host,
}))]]), {
  authorize: functionHostAuthorizer(functionKey), machineOnly: new Set(), machineFunctions: new Set(),
})
const gateway = await startPreviewGateway({
  origin: null, port: 0, application: host.origin, publicDirectory: process.argv[2],
  preview: { page: '/', functions: ['renew'], breg: {} },
  productId: 'permits', sessionProducts, session, passes, functionKey, declarationDigest: 'd'.repeat(64),
  functionProducts: { renew: ['notifications'] }, functionServiceProducts: { renew: { role: 'writer', products: ['notifications'] } },
})
try {
  const page = query => fetch(gateway.origin + '/api/functions/renew?' + query, {
    method: 'POST', headers: { origin: gateway.origin, 'registry-client': 'page' },
  })
  const writer = page('')
  await atDoor.promise
  const live = Promise.withResolvers()
  const finish = Promise.withResolvers()
  const other = defineFunction('renew', async () => {
    live.resolve()
    await finish.promise
    throw new FunctionProblem(429, 'application.limited', 'Try again later')
  }).handle(new Request(gateway.origin + '/api/functions/renew', {
    headers: platformHeaders({ 'registry-call-id': 'b'.repeat(32) }),
  }), hostCall({ productsUrl: new URL(listener.origin).host }))
  await live.promise
  allowRelay.resolve()
  const written = await writer
  finish.resolve()
  const bystander = await other
  assert.equal(written.status, 204)
  assert.deepEqual([bystander.status, (await bystander.json()).outcomeUnknown], [429, false])
  handler = module
  for (const [write, status, unknown] of [['none', 429, false], ['keyed', 503, true]]) {
    const answer = await page('write=' + write)
    const { code, traceId, outcomeUnknown } = await answer.json()
    assert.equal(answer.status, status)
    assert.deepEqual([code, outcomeUnknown], ['function.rate-limited', unknown])
    assert.match(traceId, /^[0-9a-f]{32}$/u)
    assert.equal(answer.headers.get('registry-call-id'), traceId)
    assert.equal(answer.headers.get('retry-after'), '60')
    assert.equal(answer.headers.get('content-type'), 'application/problem+json')
    assert.equal(answer.headers.get('registry-session-answer'), null)
  }
  assert.deepEqual(reached, [['POST', 'Bearer synthetic-service'], ['POST', 'Bearer synthetic-page']])
} finally {
  allowRelay.resolve()
  await gateway.close()
  await host.close()
  await listener.close()
  await new Promise(resolve => product.close(resolve))
}
`, compiled, join(root, 'preview'))
})


test('preview credential and relay refusals map through a generated handler like Session', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--products', 'notifications',
    '--preview-function', 'renew=notifications:notifications', '--preview-service-function', 'renew=notifications:notifications')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  runScript(callFixtures + pageSessionFixture + String.raw`
import assert from 'node:assert/strict'
import { writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
const preview = pathToFileURL(process.argv[3] + '/')
const directory = pathToFileURL(process.argv[2] + '/')
const { defineFunction } = await import(new URL('server.js', directory))
const { createCallPasses, startCallListener } = await import(new URL('call-pass.mjs', preview))
const { startPreviewGateway } = await import(new URL('gateway.mjs', preview))
const { startFunctionHost, functionHostAuthorizer } = await import(new URL('host.mjs', preview))
await writeFile(new URL('index.html', directory), '<p>Preview</p>')
const passes = createCallPasses()
const listener = await startCallListener({ passes, log() {} })
const functionKey = crypto.randomUUID()
const handler = defineFunction('renew', async (request, ctx) => {
  const authority = new URL(request.url).searchParams.get('authority') === 'caller' ? ctx.asCaller : ctx.asService
  await authority.notifications.call('submitMessage', { idempotencyKey: 'fixture-key', body: {
    senderProfile: 'notifier', to: { email: 'fixture@example.test' }, content: { text: 'Fixture' },
  } })
  return new Response(null, { status: 204 })
})
const host = await startFunctionHost(new Map([['renew', request => handler.handle(request, hostCall({
  productsUrl: new URL(listener.origin).host,
}))]]), {
  authorize: functionHostAuthorizer(functionKey), machineOnly: new Set(), machineFunctions: new Set(),
})
// Session answers a service swap whose credential it cannot read as
// unavailable, and refuses a product the person has no mapping for.
const unreached = { origin: 'http://127.0.0.1:9', kind: 'notifications' }
const sessionProducts = { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' }, notifications: unreached }
const session = await pageSession(preview, {
  passes, sessionProducts, serviceProducts: { notifications: unreached }, actorProducts: ['permits'],
  functionProducts: { renew: ['notifications'] },
  functionServiceProducts: { renew: { role: 'writer', products: ['notifications'] } },
  swap: authority => authority === 'service' ? sessionAnswer(503, 'unavailable') : 'Bearer synthetic-page',
})
const gateway = await startPreviewGateway({
  origin: null, port: 0, application: host.origin, publicDirectory: process.argv[2],
  preview: { page: '/', functions: ['renew'], breg: {} },
  productId: 'permits', sessionProducts, session, passes, functionKey, declarationDigest: 'd'.repeat(64), log() {},
  functionProducts: { renew: ['notifications'] },
  functionServiceProducts: { renew: { role: 'writer', products: ['notifications'] } },
})
try {
  for (const [authority, status, code, retryAfter] of [
    ['service', 503, 'function.busy', '1'], ['caller', 500, 'function.failed', null],
  ]) {
    const answer = await fetch(gateway.origin + '/api/functions/renew?authority=' + authority, {
      method: 'POST', headers: { origin: gateway.origin, 'registry-client': 'page' },
    })
    assert.equal(answer.status, status, authority)
    assert.equal(answer.headers.get('retry-after'), retryAfter)
    assert.equal(answer.headers.get('content-type'), 'application/problem+json')
    const body = await answer.json()
    assert.deepEqual([body.code, body.status, body.outcomeUnknown, body.traceId],
      [code, status, false, answer.headers.get('registry-call-id')])
  }
} finally {
  await gateway.close()
  await host.close()
  await listener.close()
}
`, compiled, join(root, 'preview'))
})

test('preview can relay a second browser POST while a read-only handler stays retryable', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'read-only',
    '--preview-function', 'other')
  assert.equal(result.status, 0, result.stderr)
  runScript(callFixtures + pageSessionFixture + String.raw`
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
const preview = pathToFileURL(process.argv[3] + '/')
const directory = pathToFileURL(process.argv[2] + '/')
const { defineFunction, FunctionProblem } = await import(new URL('server.js', directory))
const { createCallPasses, startCallListener } = await import(new URL('call-pass.mjs', preview))
const { startPreviewGateway } = await import(new URL('gateway.mjs', preview))
const { startFunctionHost, functionHostAuthorizer } = await import(new URL('host.mjs', preview))
await writeFile(new URL('index.html', directory), '<p>Preview</p>')
const passes = createCallPasses()
const listener = await startCallListener({ passes, log() {} })
const functionKey = crypto.randomUUID()
const firstStarted = Promise.withResolvers()
const secondStarted = Promise.withResolvers()
const secondMayFinish = Promise.withResolvers()
const handlers = [
  defineFunction('read-only', async () => {
    firstStarted.resolve()
    await secondStarted.promise
    throw new FunctionProblem(429, 'application.limited', 'Try again later')
  }),
  defineFunction('other', async () => {
    secondStarted.resolve()
    await secondMayFinish.promise
    return new Response(null, { status: 204 })
  }),
]
const host = await startFunctionHost(new Map(handlers.map(handler => [handler.name, request =>
  handler.handle(request, hostCall({ productsUrl: new URL(listener.origin).host })),
])), { authorize: functionHostAuthorizer(functionKey), machineOnly: new Set(), machineFunctions: new Set() })
// Neither handler calls a product, so the Session double swaps nothing.
const sessionProducts = { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' } }
const session = await pageSession(preview, { passes, sessionProducts })
const gateway = await startPreviewGateway({
  origin: null, port: 0, application: host.origin, publicDirectory: process.argv[2],
  preview: { page: '/', functions: handlers.map(handler => handler.name), breg: {} },
  productId: 'permits', sessionProducts, session, passes, functionKey, declarationDigest: 'd'.repeat(64),
})
// Keep browser traffic outside the preview process, just like a real page.
const browser = async name => {
  const { stdout } = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', [
    'const [origin, name] = process.argv.slice(1)',
    'const answer = await fetch(origin + "/api/functions/" + name, { method: "POST", headers: { origin, "registry-client": "page" } })',
    'console.log(JSON.stringify([answer.status, answer.status === 204 ? null : await answer.json()]))',
  ].join('\n'), gateway.origin, name], { timeout: 60_000 })
  return JSON.parse(stdout)
}
try {
  const first = browser('read-only')
  await Promise.race([firstStarted.promise, first.then(([status]) => assert.fail('First handler did not start: ' + status))])
  const second = browser('other')
  let firstAnswer
  try {
    firstAnswer = await Promise.race([first, second.then(([status]) => assert.fail('Second handler answered early: ' + status))])
  } finally {
    secondMayFinish.resolve()
    assert.deepEqual(await second, [204, null])
  }
  assert.deepEqual([firstAnswer[0], firstAnswer[1].status, firstAnswer[1].outcomeUnknown], [429, 429, false])
} finally {
  await gateway.close()
  await host.close()
  await listener.close()
}
`, compile(), join(root, 'preview'))
})

test('a function-owned HttpOnly cookie makes a round trip without Session cookies', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
globalThis.fetch = async () => new Response(null, { status: 204 })
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const preference = 'screen=compact; Path=/api/functions/renew; HttpOnly; Secure; SameSite=Strict'
const handler = defineFunction('renew', request => Response.json({ cookie: request.headers.get('cookie') }, {
  headers: { 'set-cookie': preference },
}))
const call = (caller, cookie) => handler.handle(new Request('https://app.example/api/functions/renew', {
  headers: { ...platformHeaders({ 'registry-call-caller': encode(caller) }), Cookie: cookie },
}), hostCall())
const first = await call(person, 'ReGiStRy-SeSsIoN=opaque')
assert.deepEqual(first.headers.getSetCookie(), [preference])
assert.deepEqual(await first.json(), { cookie: null })
const ownCookie = first.headers.getSetCookie()[0].split(';')[0]
const runNamespace = '00000000000040008000000000000123'
const otherRunNamespace = '00000000000040008000000000000456'
const ordinaryCookies = [ownCookie, 'registry-session-preference=harmless', 'registry-signin-return=harmless',
  'rstack_dev_session_preference=harmless']
const cookies = [
  'ReGiStRy-SiGnIn=opaque',
  '__HOST-Registry-Session=opaque',
  '__Host-Registry-SignIn=opaque',
  'registry-session-' + runNamespace + '=opaque',
  'registry-signin-' + runNamespace + '=opaque',
  '__host-registry-session-' + runNamespace + '=opaque',
  '__host-registry-signin-' + runNamespace + '=opaque',
  'registry-session-' + otherRunNamespace + '=opaque',
  'registry-signin-' + otherRunNamespace + '=opaque',
  '__host-registry-session-' + otherRunNamespace + '=opaque',
  '__host-registry-signin-' + otherRunNamespace + '=opaque',
  'rstack_dev_session_' + runNamespace + '=opaque',
  'rstack_dev_session_' + otherRunNamespace + '=opaque',
  '__secure-rstack_dev_session_' + runNamespace + '=opaque',
  '__secure-rstack_dev_session_' + otherRunNamespace + '=opaque',
  ...ordinaryCookies,
].join('; ')
assert.deepEqual(await (await call(person, cookies)).json(), { cookie: ordinaryCookies.join('; ') })
assert.deepEqual(await (await call(machineCaller, cookies)).json(), { cookie: null })
`, compile())
})

test('error response streams settle before the status and outcome are sent', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--products', 'notifications',
    '--preview-machine-function', 'renew', '--preview-service-function', 'renew=notifications:notifications')
  assert.equal(result.status, 0, result.stderr)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const writes = []
globalThis.fetch = async (url, init) => {
  if (init.method === 'DELETE') return new Response(null, { status: 204 })
  writes.push(init.method)
  return Response.json({ id: '00000000-0000-4000-8000-000000000001', status: 'queued',
    links: { cancel: '/cancel', self: '/message' } }, { status: 202 })
}
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const request = (timeout = '10000') => new Request('http://app.example/api/functions/renew', {
  headers: platformHeaders({ 'registry-call-caller': encode(machineCaller), 'idempotency-key': 'fixture',
    'registry-call-timeout': timeout }),
})
const retry = { 'retry-after': '7' }
const small = hostCall({ limits: { timeoutSeconds: 1, bodyBytes: 8 } })
const staticAnswer = await defineFunction('renew', () =>
  new Response('Try soon', { status: 429, headers: { ...retry, 'x-detail': 'kept' } })).handle(request(), small)
assert.equal(staticAnswer.status, 429)
assert.equal(staticAnswer.headers.get('retry-after'), '7')
assert.equal(staticAnswer.headers.get('x-detail'), 'kept')
assert.equal(await staticAnswer.text(), 'Try soon')
let stalledCancelled = false
for (const [body, headers] of [
  [new Uint8Array(9), retry],
  [new Uint8Array(9), { ...retry, 'content-length': '9' }],
  [new ReadableStream({ pull() { throw new Error('fixture read failure') } }), retry],
  [new ReadableStream({ cancel() { stalledCancelled = true } }), retry],
]) {
  const answer = await defineFunction('renew', () => new Response(body, { status: 429, headers }))
    .handle(request('400'), small)
  assert.equal(answer.status, 503)
  assert.equal(answer.headers.get('retry-after'), '7')
  assert.equal((await answer.json()).outcomeUnknown, true)
}
assert.equal(stalledCancelled, true)

const allowBody = Promise.withResolvers()
const pulled = Promise.withResolvers()
const handler = defineFunction('renew', (_request, ctx) => new Response(new ReadableStream({
  async pull(stream) {
    pulled.resolve()
    await allowBody.promise
    await ctx.asService.notifications.call('submitMessage', { idempotencyKey: 'fixture-write', body: {
      senderProfile: 'notifier', to: { email: 'fixture@example.test' }, content: { text: 'Fixture' },
    } })
    stream.enqueue(new TextEncoder().encode('Try later'))
    stream.close()
  },
}, { highWaterMark: 0 }), { status: 429, headers: retry }))
const pending = handler.handle(request(), hostCall())
await pulled.promise
allowBody.resolve()
const answer = await pending
const payload = await answer.text()
assert.equal(answer.status, 503, JSON.stringify([payload, writes]))
assert.equal(answer.headers.get('retry-after'), '7')
assert.equal(JSON.parse(payload).outcomeUnknown, true)
assert.deepEqual(writes, ['POST'])
const encoder = new TextEncoder()
const write = ctx => ctx.asService.notifications.call('submitMessage', { idempotencyKey: 'fixture-late-write', body: {
  senderProfile: 'notifier', to: { email: 'fixture@example.test' }, content: { text: 'Fixture' },
} })
const eager = await defineFunction('renew', (_request, ctx) => new Response(new ReadableStream({
  async start(controller) {
    await write(ctx)
    controller.enqueue(encoder.encode('Refused'))
    controller.close()
  },
}), { status: 422 })).handle(request(), hostCall())
let starvedCancelled = false
let exhaustion = 0
const starved = await defineFunction('renew', () => {
  exhaustion = performance.now() + 200
  return new Response(new ReadableStream({
    pull(controller) {
      if (performance.now() >= exhaustion) controller.close()
      else controller.enqueue(new Uint8Array(0))
    },
    cancel() { starvedCancelled = true },
  }, { highWaterMark: 0 }), { status: 422 })
}).handle(request('120'), small)
assert.deepEqual([eager.status, eager.headers.get('registry-function-outcome'), starved.status, starvedCancelled],
  [422, 'unknown', 503, true])
const eagerPull = await defineFunction('renew', (_request, ctx) => new Response(new ReadableStream({
  async pull(controller) {
    await write(ctx)
    controller.enqueue(encoder.encode('Refused'))
    controller.close()
  },
}), { status: 422 })).handle(request(), hostCall())
assert.equal(eagerPull.status, 503)
assert.equal(eagerPull.headers.get('registry-function-outcome'), 'unknown')
const eagerAsyncPull = await defineFunction('renew', async (_request, ctx) => {
  const produced = Promise.withResolvers()
  const response = new Response(new ReadableStream({
    async pull(controller) {
      await write(ctx)
      controller.enqueue(encoder.encode('Refused'))
      controller.close()
      produced.resolve()
    },
  }), { status: 422 })
  await produced.promise
  return response
}).handle(request(), hostCall())
assert.ok([422, 503].includes(eagerAsyncPull.status))
assert.equal(eagerAsyncPull.headers.get('registry-function-outcome'), 'unknown')
await eagerAsyncPull.body?.cancel()
const disconnect = new AbortController()
let reads = 0
let disconnectedBody = false
const interrupted = await defineFunction('renew', () => new Response(new ReadableStream({
  pull(controller) {
    if (++reads === 1) setImmediate(() => disconnect.abort())
    if (reads === 512) controller.close()
    else controller.enqueue(new Uint8Array(0))
  },
  cancel() { disconnectedBody = true },
}, { highWaterMark: 0 }), { status: 422 }))
  .handle(new Request(request(), { signal: disconnect.signal }), small)
assert.deepEqual([interrupted.status, disconnectedBody], [503, true])
assert.ok(reads < 512)
const tiny = await defineFunction('renew', () => new Response(new ReadableStream({
  start(controller) {
    for (const byte of encoder.encode('Refused')) {
      controller.enqueue(new Uint8Array(0))
      controller.enqueue(Uint8Array.of(byte))
    }
    controller.close()
  },
}), { status: 422 })).handle(request(), small)
assert.equal(tiny.status, 422)
assert.equal(await tiny.text(), 'Refused')
for (const status of [422, 500]) {
  for (const writeFirst of [false, true]) {
    const streamed = defineFunction('renew', async (_request, ctx) => {
      if (writeFirst) await write(ctx)
      return new Response(new ReadableStream({
        async pull(controller) {
          await write(ctx)
          controller.enqueue(encoder.encode('Refused'))
          controller.close()
        },
      }, { highWaterMark: 0 }), { status, headers: retry })
    })
    const reply = await streamed.handle(request(), hostCall())
    assert.equal(reply.status, 503)
    assert.equal(reply.headers.get('registry-function-outcome'), 'unknown')
    assert.equal((await reply.json()).outcomeUnknown, true)
  }
  const quiet = await defineFunction('renew', () => new Response('Refused', { status })).handle(request(), small)
  assert.equal(quiet.status, status)
  assert.equal(quiet.headers.get('registry-function-outcome'), null)
  assert.equal(await quiet.text(), 'Refused')
  for (const [body, headers] of [
    [new Uint8Array(9), {}],
    [new Uint8Array(9), { 'content-length': '9' }],
    [new ReadableStream({ pull() { throw new Error('fixture read failure') } }), {}],
    [new ReadableStream(), {}],
  ]) {
    const reply = await defineFunction('renew', () => new Response(body, { status, headers })).handle(request('400'), small)
    assert.equal(reply.status, 503)
    assert.equal(reply.headers.get('registry-function-outcome'), 'unknown')
    assert.equal((await reply.json()).outcomeUnknown, true)
  }
}
`, compile())
})

test('the host can report the refusal status when it releases a declined pass', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const statuses = []
globalThis.fetch = async (url, init) => {
  assert.equal(new URL(url).pathname, '/registry-call-pass')
  assert.equal(init.method, 'DELETE')
  statuses.push(new Headers(init.headers).get('registry-function-status'))
  return new Response(null, { status: 204 })
}
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const handler = defineFunction('renew', () => assert.fail('a declined call must not run'))
const request = new Request('https://app.example/api/functions/renew', { headers: platformHeaders() })
await handler.releaseNotStarted(request, hostCall(), 405)
await handler.releaseNotStarted(request, hostCall())
assert.deepEqual(statuses, ['405', '503'])
`, compile())
})

test('the host can release a declined pass without ending an admitted call', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const { createCallPasses, startCallListener } = await import(pathToFileURL(process.argv[3]))
const passes = createCallPasses({ limit: 2 })
const listener = await startCallListener({ passes, log() {} })
const owner = Symbol()
const makePass = id => passes.mint({
  owner, callId: id, functionName: 'renew', deadline: performance.now() + 10000, declarationDigest: 'd'.repeat(64),
  products: [], forward: () => assert.fail('release is not a product call'),
})
const activeId = 'a'.repeat(32)
const admitted = makePass(activeId)
const declined = makePass(callId)
const makeRequest = (id, credential) => new Request('https://app.example/api/functions/renew', {
  headers: platformHeaders({ 'registry-call-id': id, 'registry-call-pass': credential }),
})
const host = hostCall({ productsUrl: new URL(listener.origin).host })
const began = Promise.withResolvers()
const finish = Promise.withResolvers()
const handler = defineFunction('renew', async () => {
  began.resolve()
  await finish.promise
  return new Response(null, { status: 204 })
})
const running = handler.handle(makeRequest(activeId, admitted), host)
try {
  await began.promise
  assert.equal(makePass('b'.repeat(32)), undefined)
  assert.equal(handler.notStarted(makeRequest(callId, declined)).status, 503)
  await handler.releaseNotStarted(makeRequest('bad-id', declined), host)
  assert.ok(passes.find(declined))
  await handler.releaseNotStarted(makeRequest(callId, declined), host)
  assert.equal(passes.find(declined), undefined)
  assert.ok(passes.find(admitted))
  assert.ok(makePass('b'.repeat(32)))
} finally {
  finish.resolve()
  await running
  await settle()
  await listener.close()
}
`, compile(), join(root, 'preview', 'call-pass.mjs'))
})

test('EOF, cancellation and errors all release a function call pass', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const released = []
globalThis.fetch = async (_url, init) => {
  assert.equal(init.method, 'DELETE')
  released.push(new Headers(init.headers).get('traceparent').split('-')[1])
  return new Response(null, { status: 204 })
}
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const outcomes = {}
for (const [i, mode] of ['done', 'head', 'oversized', 'error', 'deadline'].entries()) {
  const id = String(i + 1).repeat(32)
  const request = new Request('https://app.example/api/functions/renew', {
    method: mode === 'head' ? 'HEAD' : 'GET',
    headers: platformHeaders({ 'registry-call-id': id, 'registry-call-timeout': mode === 'deadline' ? '50' : '1000' }),
  })
  let authorBody
  let cancelled = false
  const handle = defineFunction('renew', () => new Response(new ReadableStream({
    start(controller) {
      authorBody = controller
      if (mode === 'done' || mode === 'oversized') controller.enqueue(new Uint8Array(5))
      if (mode === 'done') controller.close()
    },
    cancel() { cancelled = true },
  })))
  const answer = await handle.handle(request, hostCall())
  if (mode === 'done') assert.equal((await answer.arrayBuffer()).byteLength, 5)
  if (mode === 'head') await answer.body.cancel()
  if (mode === 'oversized') {
    const reader = answer.body.getReader()
    assert.ok((await reader.read()).value.byteLength > 4)
    await reader.cancel('answer too large')
  }
  if (mode === 'error') authorBody.error(new Error('fixture stream failure'))
  if (mode === 'deadline') await assert.rejects(answer.arrayBuffer(), { name: 'TimeoutError' })
  await settle()
  outcomes[mode] = released.filter(releasedId => releasedId === id).length
  if (mode === 'head' || mode === 'oversized' || mode === 'deadline') assert.equal(cancelled, true)
  if (mode === 'error') await assert.rejects(answer.arrayBuffer(), /fixture stream failure/u)
}
assert.deepEqual(outcomes, { done: 1, head: 1, oversized: 1, error: 1, deadline: 1 })
`, compile())
})

test('a door-refused generated write does not count against another live handler', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--products', 'notifications',
    '--preview-function', 'renew=notifications:notifications', '--preview-service-function', 'renew=notifications:notifications')
  assert.equal(result.status, 0, result.stderr)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { pathToFileURL } from 'node:url'
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const originalFetch = globalThis.fetch
let replacementCalls = 0
globalThis.fetch = (...args) => {
  replacementCalls++
  return originalFetch(...args)
}
const live = Promise.withResolvers()
const finish = Promise.withResolvers()
const released = Promise.withResolvers()
const seen = []
const peer = createServer((incoming, response) => {
  incoming.resume()
  incoming.on('end', () => {
    if (incoming.url === '/registry-call-pass') {
      response.writeHead(204).end()
      released.resolve()
      return
    }
    seen.push(incoming.method)
    response.writeHead(429, {
      'content-type': 'application/problem+json', 'registry-session-answer': '1', 'retry-after': '13',
    }).end(JSON.stringify({ status: 429, code: 'session.rate-limited',
      type: 'https://id.registrystack.org/problems/registry-platform/session/rate-limited' }))
  })
})
peer.listen(0, '127.0.0.1')
await once(peer, 'listening')
const productsUrl = '127.0.0.1:' + peer.address().port
const call = (handler, headers = {}) => handler.handle(
  new Request('http://app.example/api/functions/renew', { headers: platformHeaders(headers) }),
  hostCall({ productsUrl }),
)
const other = call(defineFunction('renew', async () => {
  live.resolve()
  await finish.promise
  throw new FunctionProblem(429, 'application.limited', 'Try again later')
}), { 'registry-call-id': 'b'.repeat(32) })
try {
  await live.promise
  const refused = await call(defineFunction('renew', async (_request, ctx) => {
    await ctx.asService.notifications.call('submitMessage', { idempotencyKey: 'fixture-key', body: {
      senderProfile: 'notifier', to: { email: 'holder@example.test' }, content: { text: 'Fixture' },
    } })
    return new Response(null, { status: 204 })
  }))
  const refusal = await refused.json()
  await released.promise
  finish.resolve()
  const bystander = await other
  assert.deepEqual(seen, ['POST'])
  assert.deepEqual([bystander.status, (await bystander.json()).outcomeUnknown], [429, false])
  assert.deepEqual([refused.status, refusal.outcomeUnknown], [429, false])
  assert.equal(replacementCalls, 0, 'the author fetch replacement never sees door requests')
} finally {
  finish.resolve()
  await other
  await settle()
  await new Promise(resolve => peer.close(resolve))
}
`, compile())
})

test('K2 maps door and product failures and preserves write uncertainty', async t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--products', 'notifications',
    '--preview-function', 'renew=notifications:notifications', '--preview-service-function', 'renew=notifications:notifications')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  const setup = callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
let reply
globalThis.fetch = async (url, init) => {
  if (new URL(url).hostname === 'outbound.example') peerDispatch(init.method)
  return new URL(url).pathname === '/registry-call-pass' ? new Response(null, { status: 204 }) : reply()
}
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const door = (code, status) => () => Response.json({
  type: 'https://id.registrystack.org/problems/registry-platform/session/' + code, status, code: 'session.' + code,
}, { status, headers: { 'content-type': 'application/problem+json', 'registry-session-answer': '1', 'retry-after': '4' } })
const product = (status, retryAfter) => () => {
  const code = { 403: 'profile.not-authorized', 413: 'request.body-too-large', 422: 'request.unprocessable' }[status]
    ?? 'message.not-visible'
  return Response.json({ type: 'https://id.registrystack.org/problems/registry-notifications/' + code.replace('.', '/'),
    title: 'Product problem', detail: 'The product refused the request.', status, code, traceId: callId },
  { status, headers: { 'content-type': 'application/problem+json', traceparent: '00-' + callId + '-a'.padEnd(17, 'a') + '-01',
    ...(retryAfter && { 'retry-after': retryAfter }) } })
}
const call = (handler, caller = person, time = '10000', showErrors = false) => defineFunction('renew', handler).handle(
  new Request('http://127.0.0.1/api/functions/renew', {
    headers: platformHeaders({ 'registry-call-caller': encode(caller), 'registry-call-timeout': time, 'idempotency-key': 'given' }),
  }), hostCall(showErrors ? { dev: { showErrors: true } } : {}))
const get = async (_request, ctx) => {
  await ctx.asService.notifications.call('getMessage', { path: { messageId: '00000000-0000-4000-8000-000000000001' } })
  return new Response(null, { status: 204 })
}
const assertProblem = async (promise, status, code, unknown = false, product, retryAfter) => {
  const answer = await promise
  assert.equal(answer.status, status, code)
  const body = await answer.json()
  assert.deepEqual([body.code, body.traceId, body.outcomeUnknown, body.product], ['function.' + code, callId, unknown, product], code)
  assert.equal(answer.headers.get('registry-function-outcome'), unknown ? 'unknown' : null)
  assert.equal(answer.headers.get('retry-after'), retryAfter ?? null, code)
  return body
}
const message = { senderProfile: 'notifier', to: { email: 'fixture@example.test' }, content: { text: 'Fixture' } }
const submitMessage = ctx => ctx.asService.notifications.call('submitMessage', { idempotencyKey: 'fixture-write', body: message })
const queuedMessage = () => Response.json({ id: '00000000-0000-4000-8000-000000000001', status: 'queued',
  links: { cancel: '/cancel', self: '/message' } }, { status: 202 })
`
  const actingFor = setup + String.raw`
const unsupported = {
  type: 'https://id.registrystack.org/problems/registry-platform/acting-for/unsupported',
  title: 'Acting for a party not supported', status: 403, code: 'acting-for.unsupported',
}
const problemHeaders = { 'content-type': 'application/problem+json', 'cache-control': 'no-store' }
const headers = { ...problemHeaders, 'registry-session-answer': '1' }
const refused = () => Response.json(unsupported, { status: 403, headers })
reply = refused
const write = async (_request, ctx) => {
  await ctx.asCaller.notifications.call('submitMessage', { idempotencyKey: 'caller-write', body: message })
  return new Response(null, { status: 204 })
}
const assertUnsupported = async handler => {
  const answer = await call(handler)
  const { code, product, productCode, outcomeUnknown } = await answer.json()
  assert.deepEqual({ status: answer.status, code, product, productCode, outcomeUnknown }, {
    status: 403, code: 'function.product-refused', product: 'notifications', productCode: 'acting-for.unsupported',
    outcomeUnknown: false,
  })
  assert.equal(answer.headers.get('registry-function-outcome'), null)
}
`
  await t.test('asCaller read reports acting-for.unsupported', () => runScript(actingFor + String.raw`
await assertUnsupported(async (_request, ctx) => {
  await ctx.asCaller.notifications.call('getMessage', { path: { messageId: '00000000-0000-4000-8000-000000000001' } })
  return new Response(null, { status: 204 })
})
`, compiled))
  await t.test('asCaller first write refused with acting-for.unsupported was not forwarded', () => runScript(actingFor + String.raw`
await assertUnsupported(write)
`, compiled))
  await t.test('acting-for.unsupported cannot clear an earlier write', () => runScript(actingFor + String.raw`
await assertProblem(call(async (request, ctx) => {
  reply = queuedMessage
  await submitMessage(ctx)
  reply = refused
  return write(request, ctx)
}), 403, 'product-refused', true, 'notifications')
`, compiled))
  await t.test('asCaller writes keep product validation for acting-for.unsupported lookalikes', () => runScript(actingFor + String.raw`
for (const [problem, status, responseHeaders] of [
  [unsupported, 403, problemHeaders],
  [{ ...unsupported, type: 'https://id.registrystack.org/problems/registry-platform/session/refused' }, 403, headers],
  [{ ...unsupported, status: 409 }, 403, headers],
  [{ ...unsupported, status: 409 }, 409, headers],
]) {
  reply = () => Response.json(problem, { status, headers: responseHeaders })
  const body = await assertProblem(call(write), status, 'product-refused', true, 'notifications')
  assert.equal(body.productCode, undefined)
}
`, compiled))
  runScript(setup + String.raw`
for (const [failure, status, code, productRef, retryAfter] of [
  [door('expired', 401), 401, 'sign-in-expired'],
  [door('call-ended', 403), 504, 'timeout'],
  [door('restarted', 503), 503, 'busy', undefined, '4'],
  [door('busy', 503), 503, 'busy', undefined, '4'],
  [door('unavailable', 503), 503, 'busy', undefined, '4'],
  [door('refused', 403), 500, 'failed'],
  [door('declaration-mismatch', 409), 503, 'not-started', undefined, '1'],
  [product(401), 502, 'upstream-failed', 'notifications'],
  [product(429, '7'), 503, 'busy', undefined, '7'],
  [product(503, '9'), 503, 'busy', undefined, '9'],
  [product(412), 412, 'precondition-failed', 'notifications'],
  ...[403, 404, 409, 413, 422].map(status => [product(status), status, 'product-refused', 'notifications']),
  [product(500), 502, 'upstream-failed', 'notifications'],
  [product(504), 504, 'upstream-failed', 'notifications'],
  [() => { throw new TypeError('network') }, 502, 'upstream-failed', 'notifications'],
]) {
  reply = failure
  const answer = await assertProblem(call(get), status, code, false, productRef, retryAfter)
  if (code === 'product-refused' && status === 403) assert.equal(answer.productCode, 'profile.not-authorized')
}
reply = product(413)
await assertProblem(call(async (_request, ctx) => {
  await submitMessage(ctx)
  return new Response(null, { status: 204 })
}), 413, 'product-refused', false, 'notifications')
const rejected = await call(() => new Response('Check the input', {
  status: 422, headers: { 'Registry-Function-Outcome': 'unknown' },
}))
assert.equal(rejected.status, 422)
assert.equal(rejected.headers.get('registry-function-outcome'), null)
reply = queuedMessage
const writtenRefusal = body => async (_request, ctx) => {
  await submitMessage(ctx)
  return new Response(body, { status: 422 })
}
const bodiedRefusal = await call(writtenRefusal('Check the input'))
const emptyRefusal = await call(writtenRefusal(null))
const rawRefusal = await call(async () => {
  await fetch('https://outbound.example', { method: 'POST' })
  return new Response('Check the input', { status: 422 })
})
const workRefusal = await call(async (_request, ctx) => {
  const work = Promise.resolve()
  ctx.afterResponse(work)
  await work
  return new Response(null, { status: 422 })
})
const { createFunctionInvoker } = await import(new URL('../node_modules/@registrystack/client/dist/core.js',
  pathToFileURL(process.argv[2] + '/')))
globalThis.location = { origin: 'https://app.example' }
const keys = []
const invoke = createFunctionInvoker({ renew: '/api/functions/renew' }, {
  fetch: async (_url, init) => {
    keys.push(new Headers(init.headers).get('idempotency-key'))
    return keys.length === 1 ? call(writtenRefusal('Check the input')) : new Response(null, { status: 204 })
  },
}).attempt('renew')
const failed = await invoke()
assert.equal((await invoke()).ok, true)
assert.equal((await invoke()).ok, true)
const ordinaryEffects = {
  statuses: [bodiedRefusal, emptyRefusal, rawRefusal, workRefusal].map(response => response.status),
  markers: [bodiedRefusal, emptyRefusal, rawRefusal, workRefusal].map(response => response.headers.get('registry-function-outcome')),
  caller: [failed.outcomeUnknown, keys[0] === keys[1], keys[1] === keys[2]],
}
assert.equal(await bodiedRefusal.text(), 'Check the input')
await rawRefusal.body?.cancel()
const explicitRefusal = async (_request, ctx) => {
  try {
    await ctx.asService.notifications.call('submitMessage', { idempotencyKey: 'fixture-write', body: {
      senderProfile: 'notifier', to: { email: 'fixture@example.test' }, content: { text: 'Fixture' },
    } })
  } catch (error) {
    assert.equal(error.name, 'RegistryError')
  }
  throw new FunctionProblem(502, 'application.invalid', 'Check the input', {
    type: 'https://app.example/problems/invalid', outcomeUnknown: false,
  })
}
for (const [productAnswer, unknown] of [
  [reply, false],
  [product(422), false],
  [() => new Response(null, { status: 303, headers: { location: '/receipt' } }), true],
  [() => { throw new TypeError('The product answer was lost.') }, true],
]) {
  reply = productAnswer
  const explicitlyRefused = await call(explicitRefusal)
  assert.equal(explicitlyRefused.status, 502)
  assert.equal(explicitlyRefused.headers.get('registry-function-outcome'), unknown ? 'unknown' : 'not-written')
  const body = await explicitlyRefused.json()
  assert.equal(body.type, 'https://app.example/problems/invalid')
  assert.equal(body.outcomeUnknown, unknown)
}
for (const productAnswer of [
  () => Response.json({ status: 422 }, { status: 422, headers: { 'content-type': 'application/problem+json' } }),
  () => new Response(new ReadableStream({
    pull(controller) { controller.error(new Error('The answer did not finish.')) },
  }), { status: 422, headers: { 'content-type': 'application/problem+json' } }),
]) {
  reply = productAnswer
  const ordinary = await call(async (_request, ctx) => {
    await assert.rejects(submitMessage(ctx), { name: 'RegistryError', status: 422 })
    return new Response('Check the input', { status: 422 })
  })
  assert.equal(ordinary.status, 422)
  assert.equal(ordinary.headers.get('registry-function-outcome'), 'unknown')
  assert.equal(await ordinary.text(), 'Check the input')
  const explicitlyRefused = await call(explicitRefusal)
  assert.equal(explicitlyRefused.status, 502)
  assert.equal(explicitlyRefused.headers.get('registry-function-outcome'), 'unknown')
  assert.equal((await explicitlyRefused.json()).outcomeUnknown, true)
}
const queued = Promise.withResolvers()
reply = () => queued.promise
let queuedProduct
const earlyRefusal = await call((_request, ctx) => {
  throw new FunctionProblem(422, 'application.invalid', 'Check the input', {
    outcomeUnknown: false,
    metadata: { toJSON() {
      queuedProduct = ctx.asService.notifications.call('submitMessage', { idempotencyKey: 'fixture-write', body: {
        senderProfile: 'notifier', to: { email: 'fixture@example.test' }, content: { text: 'Fixture' },
      } }).catch(() => undefined)
      return 'queued'
    } },
  })
})
queued.resolve(new Response(null, { status: 204 }))
await queuedProduct
const queuedResult = [earlyRefusal.headers.get('registry-function-outcome'), (await earlyRefusal.json()).outcomeUnknown]
const checkExplicitOutcome = async effect => {
  const release = Promise.withResolvers()
  const received = Promise.withResolvers()
  let pending
  const heldReply = () => {
    received.resolve()
    return release.promise
  }
  const handler = async (_request, ctx) => {
    pending = await effect(ctx, heldReply, received.promise, release.promise)
    throw new FunctionProblem(422, 'application.invalid', 'Check the input', { outcomeUnknown: false })
  }
  try {
    const response = await call(handler)
    assert.equal(response.status, 422)
    return [response.headers.get('registry-function-outcome'), (await response.json()).outcomeUnknown]
  } finally {
    release.resolve(new Response(null, { status: 204 }))
    await pending?.done
  }
}
const rawWrite = () => fetch('https://outbound.example', { method: 'POST' })
const unresolved = ['unknown', true]
const known = ['not-written', false]
const effects = [
  ['product write pending', async (ctx, hold, received) => {
    reply = hold
    const done = ctx.asService.notifications.call('submitMessage', { idempotencyKey: 'fixture-write', body: {
      senderProfile: 'notifier', to: { email: 'fixture@example.test' }, content: { text: 'Fixture' },
    } }).catch(() => undefined)
    await received
    return { done }
  }, unresolved],
  ['raw fetch pending', async (_ctx, hold, received) => {
    reply = hold
    const done = rawWrite()
    await received
    return { done }
  }, unresolved],
  ['raw fetch lost', async () => {
    reply = () => { throw new TypeError('The raw write did not answer.') }
    await assert.rejects(rawWrite())
  }, unresolved],
  ['raw fetch answered', async () => {
    reply = () => new Response(null, { status: 204 })
    await rawWrite()
  }, known],
  ['raw fetch marked after success', async () => {
    reply = () => new Response(null, { status: 204, headers: { 'Registry-Function-Outcome': 'known, UnKnOwN' } })
    await rawWrite()
  }, unresolved],
  ['observed write lost', () => peerDispatch('POST', null), unresolved],
  ['observed write refused', () => peerDispatch('POST', 409), known],
  ['observed write marked after refusal', () => peerDispatch('POST', 422,
    [Buffer.from('Registry-Function-Outcome'), Buffer.from(' unknown ')]), unresolved],
  ['afterResponse queued', (ctx, _hold, _received, queued) => { ctx.afterResponse(queued) }, unresolved],
]
const results = [['queued while serializing', queuedResult]]
for (const [name, effect] of effects) results.push([name, await checkExplicitOutcome(effect)])
const plainRefusals = []
for (const pending of [false, true]) {
  const release = Promise.withResolvers()
  const sent = Promise.withResolvers()
  reply = pending ? () => { sent.resolve(); return release.promise } : product(422)
  let write
  const refusal = await call(async (_request, ctx) => {
    write = ctx.asService.notifications.call('submitMessage', { idempotencyKey: 'fixture-write', body: {
      senderProfile: 'notifier', to: { email: 'fixture@example.test' }, content: { text: 'Fixture' },
    } }).catch(() => undefined)
    await (pending ? sent.promise : write)
    return new Response('Check the input', { status: 422, headers: { 'registry-function-outcome': 'not-written' } })
  })
  release.resolve(new Response(null, { status: 204 }))
  await write
  plainRefusals.push([refusal.status, refusal.headers.get('registry-function-outcome')])
  await refusal.text()
}
assert.deepEqual({ results, plainRefusals }, {
  results: [['queued while serializing', unresolved], ...effects.map(([name, , expected]) => [name, expected])],
  plainRefusals: [[422, null], [422, 'unknown']],
})
const rateLimited = []
for (let turns = 0; turns < 24; turns++) {
  const release = Promise.withResolvers()
  const sent = Promise.withResolvers()
  reply = () => { sent.resolve(); return release.promise }
  const answer = await call(async (_request, ctx) => {
    void submitMessage(ctx).catch(() => undefined)
    await sent.promise
    release.resolve(product(422)())
    for (let turn = 0; turn < turns; turn++) await Promise.resolve()
    return new Response(null, { status: 429 })
  })
  rateLimited.push([answer.status, answer.headers.get('registry-function-outcome')])
  await answer.body?.cancel()
}
assert.deepEqual({
  ordinaryEffects,
  rateLimited: [...new Set(rateLimited.map(item => JSON.stringify(item)))].sort(),
}, {
  ordinaryEffects: {
    statuses: [422, 422, 422, 422],
    markers: ['unknown', 'unknown', 'unknown', 'unknown'],
    caller: [true, true, false],
  },
  rateLimited: ['[429,null]', '[503,"unknown"]'],
})
assert.ok(logs.some(line => /refused.*notifications/u.test(line.message)))
assert.ok(logs.some(line => /notifications.*401/u.test(line.message)))
reply = product(500)
await assertProblem(call(get, machineCaller), 503, 'upstream-failed', false, 'notifications', '1')
await assertProblem(call(async () => new Promise(() => {}), machineCaller, '60'), 503, 'timeout', false, undefined, '1')
await assertProblem(call(async () => new Promise(() => {}), person, '60'), 504, 'timeout')
const unused = 'private synthetic error'
const fail = () => { throw new Error(unused) }
const deployed = await assertProblem(call(fail), 500, 'failed')
const dev = await assertProblem(call(fail, person, '10000', true), 500, 'failed')
assert.doesNotMatch(JSON.stringify(deployed), /private synthetic error/u)
assert.match(dev.stack, /private synthetic error/u)
const author = await call(() => { throw new FunctionProblem(422, 'application.refused', 'Check the requested action.', {
  productCode: 'closed', traceId: 'forged', status: 200,
}) })
assert.equal(author.status, 422)
const custom = await author.json()
assert.deepEqual([custom.code, custom.traceId, custom.status, custom.productCode, custom.detail],
  ['application.refused', callId, 422, 'closed', 'Check the requested action.'])
reply = () => new Response(null, { status: 204 })
const busy = () => new Response(null, { status: 429, headers: { 'retry-after': '8' } })
const written = await call(async () => {
  await fetch('https://outbound.example', { method: 'POST' })
  return busy()
})
assert.equal(written.status, 503)
assert.equal(written.headers.get('retry-after'), '8')
assert.equal((await written.json()).outcomeUnknown, true)
assert.equal((await call(busy)).status, 429)
`, compiled)
})


test('loading the function binding leaves fetch options outside a handler alone', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  runScript(String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
let reads = 0
const answer = await fetch('data:text/plain,ok', {
  get method() {
    assert.equal(++reads, 1)
    return 'GET'
  },
})
assert.equal(await answer.text(), 'ok')
assert.equal(reads, 1)
`, compiled)
})

test('Node tracks writes from replacement fetch, imported Undici and node:http', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
const { fetch: undiciFetch } = createRequire(process.argv[3] + '/package.json')('undici')
const original = globalThis.fetch
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
globalThis.fetch = (...args) => original(...args)
const trackerFetch = globalThis.fetch
const seen = []
const peer = createServer((incoming, response) => {
  if (incoming.url !== '/registry-call-pass') seen.push(incoming.method)
  response.writeHead(204).end()
})
peer.listen(0, '127.0.0.1')
await once(peer, 'listening')
const origin = 'http://127.0.0.1:' + peer.address().port
const native = method => new Promise((resolve, reject) => {
  const outgoing = request(origin, { method }, response => {
    response.on('error', reject).on('end', resolve).resume()
  })
  outgoing.on('error', reject).end()
})
try {
  const call = async ([name, write]) => {
    const handler = defineFunction('renew', async () => {
      await Promise.resolve()
      await write()
      return new Response(null, { status: 429 })
    })
    const answer = await handler.handle(new Request(origin + '/api/functions/renew', {
      headers: platformHeaders(),
    }), hostCall({ productsUrl: new URL(origin).host }))
    return [name, answer.status, answer.status === 503 ? (await answer.json()).outcomeUnknown : null]
  }
  const states = await Promise.all([
    ['replacement', () => fetch(origin, { method: 'POST' })],
    ['undici', () => undiciFetch(origin, { method: 'POST' })],
    ['http', () => native('POST')],
  ].map(call))
  assert.deepEqual(states, [
    ['replacement', 503, true], ['undici', 503, true], ['http', 503, true],
  ])
  await settle()
  assert.deepEqual(await call(['read', () => native('HEAD')]), ['read', 429, null])
  assert.notEqual(globalThis.fetch, trackerFetch)
  assert.deepEqual(seen.sort(), ['HEAD', 'POST', 'POST', 'POST'])
} finally {
  await settle()
  await new Promise(resolve => peer.close(resolve))
}
`, compiled, root)
})

test('preview Session checks and pass releases do not mark an active function outcome unknown', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { pathToFileURL } from 'node:url'
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const { createSessionGateway } = await import(new URL('preview/session-gateway.mjs', pathToFileURL(process.argv[3])))
const calls = []
const peer = createServer((incoming, response) => {
  calls.push([incoming.method, incoming.url])
  response.writeHead(incoming.url === '/pass/products/licence-registry/v1/records/licences' ? 403 : 204).end()
})
peer.listen(0, '127.0.0.1')
await once(peer, 'listening')
const origin = 'http://127.0.0.1:' + peer.address().port
const session = createSessionGateway({ publicOrigin: origin, checkOrigin: origin, passCheckOrigin: origin })
const entered = Promise.withResolvers()
const finish = Promise.withResolvers()
try {
  const handler = defineFunction('renew', async () => {
    entered.resolve()
    await finish.promise
    return new Response(null, { status: 422 })
  })
  const pending = handler.handle(new Request(origin + '/api/functions/renew', {
    headers: platformHeaders(),
  }), hostCall({ productsUrl: new URL(origin).host }))
  await entered.promise

  const refusal = await session.passCheck({
    method: 'POST', target: '/products/licence-registry/v1/records/licences',
    headers: new Headers({ authorization: 'Bearer ' + pass }),
  })
  assert.equal(refusal.response.status, 403)
  assert.equal(await session.release(pass, 422), true)
  assert.equal((await session.public({
    method: 'POST', target: '/session/sign-out', headers: new Headers(),
  })).status, 204)
  assert.deepEqual(calls, [
    ['POST', '/pass/products/licence-registry/v1/records/licences'],
    ['DELETE', '/pass/registry-call-pass'],
    ['POST', '/session/sign-out'],
  ])

  finish.resolve()
  const answer = await pending
  assert.equal(answer.status, 422)
  assert.equal(answer.headers.get('registry-function-outcome'), null)
} finally {
  finish.resolve()
  await new Promise(resolve => peer.close(resolve))
}
`, compile(), root)
})

test('outbound reads count while pending or when marked across HTTP transports', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, get } from 'node:http'
import { pathToFileURL } from 'node:url'
import { request } from 'undici'
const readStarted = Promise.withResolvers()
let releaseRead
const peer = createServer((incoming, response) => {
  if (incoming.method === 'GET' && incoming.url === '/held') {
    releaseRead = () => response.writeHead(204).end()
    readStarted.resolve()
    return
  }
  if (incoming.url === '/marked') response.setHeader('Registry-Function-Outcome', ['other', ' UnKnOwN '])
  response.writeHead(204).end()
})
peer.listen(0, '127.0.0.1')
await once(peer, 'listening')
const productsUrl = '127.0.0.1:' + peer.address().port
const origin = 'http://' + productsUrl
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const methods = {
  fetch: async url => { await fetch(url) },
  undici: async url => { await (await request(url)).body.dump() },
  node: url => new Promise((resolve, reject) => {
    get(url, response => response.resume().on('end', resolve).on('error', reject)).on('error', reject)
  }),
}
try {
  let pendingRead
  try {
    const handler = defineFunction('renew', async () => {
      pendingRead = fetch(origin + '/held')
      await readStarted.promise
      return new Response('Check the input', { status: 422 })
    })
    const answer = await handler.handle(new Request(origin + '/api/functions/renew', {
      headers: platformHeaders(),
    }), hostCall({ productsUrl }))
    assert.equal(answer.status, 422)
    assert.equal(answer.headers.get('registry-function-outcome'), 'unknown')
    assert.equal(await answer.text(), 'Check the input')
  } finally {
    releaseRead?.()
    const outbound = await pendingRead
    if (outbound) {
      assert.equal(outbound.status, 204)
      assert.equal(outbound.headers.get('registry-function-outcome'), null)
    }
  }
  for (const [transport, send] of Object.entries(methods)) {
    const results = []
    for (const marked of [false, true]) {
      const handler = defineFunction('renew', async () => {
        await send(origin + (marked ? '/marked' : '/unmarked'))
        throw new FunctionProblem(422, 'application.invalid', 'Check the input', { outcomeUnknown: false })
      })
      const answer = await handler.handle(new Request(origin + '/api/functions/renew', {
        headers: platformHeaders(),
      }), hostCall({ productsUrl }))
      results.push([answer.status, answer.headers.get('registry-function-outcome'), (await answer.json()).outcomeUnknown])
    }
    assert.deepEqual(results, [[422, 'not-written', false], [422, 'unknown', true]], transport)
    for (const status of [422, 429]) {
      const handler = defineFunction('renew', async () => {
        await send(origin + '/marked')
        return new Response('Check the input', { status })
      })
      const answer = await handler.handle(new Request(origin + '/api/functions/renew', {
        headers: platformHeaders(),
      }), hostCall({ productsUrl }))
      assert.equal(answer.status, status === 429 ? 503 : status, transport)
      assert.equal(answer.headers.get('registry-function-outcome'), 'unknown', transport)
      if (status === 429) assert.equal((await answer.json()).outcomeUnknown, true)
      else assert.equal(await answer.text(), 'Check the input')
    }
  }
} finally {
  await new Promise(resolve => peer.close(resolve))
}
`, compile())
})

test('an explicit known problem keeps the page key while an outbound read is pending', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { pathToFileURL } from 'node:url'
const held = Promise.withResolvers()
let releaseRead
const peer = createServer((incoming, response) => {
  if (incoming.method === 'GET' && incoming.url === '/held') {
    releaseRead = () => {
      releaseRead = undefined
      response.writeHead(204).end()
    }
    held.resolve()
  } else response.writeHead(204).end()
})
peer.listen(0, '127.0.0.1')
await once(peer, 'listening')
const productsUrl = '127.0.0.1:' + peer.address().port
const origin = 'http://' + productsUrl
const root = pathToFileURL(process.argv[2] + '/')
const { defineFunction, FunctionProblem } = await import(new URL('server.js', root))
const { createFunctionInvoker } = await import(new URL('../node_modules/@registrystack/client/dist/core.js', root))
globalThis.location = { origin }
let pendingRead
let marker
const handler = defineFunction('renew', async () => {
  pendingRead = fetch(origin + '/held')
  await held.promise
  throw new FunctionProblem(422, 'application.invalid', 'Check the input', { outcomeUnknown: false })
})
const keys = []
const attempt = createFunctionInvoker({ renew: '/api/functions/renew' }, {
  fetch: async (url, init) => {
    const key = new Headers(init.headers).get('idempotency-key')
    keys.push(key)
    if (keys.length > 1) return new Response(null, { status: 204 })
    const answer = await handler.handle(new Request(url, {
      method: init.method, headers: platformHeaders({ 'idempotency-key': key }),
    }), hostCall({ productsUrl }))
    marker = answer.headers.get('registry-function-outcome')
    return answer
  },
}).attempt('renew')
try {
  const refused = await attempt()
  releaseRead()
  const outbound = await pendingRead
  assert.equal(outbound.headers.get('registry-function-outcome'), null)
  assert.equal((await attempt()).ok, true)
  assert.ok(keys[0])
  assert.deepEqual([refused.status, marker, refused.outcomeUnknown, refused.problem?.outcomeUnknown, keys[1] === keys[0]],
    [422, 'unknown', true, true, true])
} finally {
  releaseRead?.()
  await new Promise(resolve => peer.close(resolve))
}
`, compile())
})

test('a queued Undici write charges every handler still in flight', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
const { Pool } = createRequire(process.argv[3] + '/package.json')('undici')
globalThis.fetch = async () => new Response(null, { status: 204 })
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
let blocked
let posts = 0
const peer = createServer((incoming, response) => {
  if (incoming.method === 'GET') blocked.resolve(() => response.writeHead(204).end())
  else {
    posts++
    response.writeHead(204).end()
  }
})
peer.listen(0, '127.0.0.1')
await once(peer, 'listening')
const origin = 'http://127.0.0.1:' + peer.address().port
const pool = new Pool(origin, { connections: 1, pipelining: 1 })
const call = run => defineFunction('renew', async (_request, ctx) => {
  await run(ctx)
  return new Response(null, { status: 429 })
}).handle(new Request(origin + '/api/functions/renew', { headers: platformHeaders() }), hostCall())
const send = async method => { await (await pool.request({ path: '/', method })).body.dump() }
try {
  for (const fromHandler of [true, false]) {
    blocked = Promise.withResolvers()
    const writeQueued = Promise.withResolvers()
    const writeFinished = Promise.withResolvers()
    const reader = call(async () => {
      await send('GET')
      await writeFinished.promise
    })
    const release = await blocked.promise
    const write = async () => {
      try {
        const pending = send('POST')
        writeQueued.resolve()
        await pending
      } finally {
        writeFinished.resolve()
      }
    }
    const writer = fromHandler ? call(write) : write()
    await writeQueued.promise
    release()
    const [readAnswer, writeAnswer] = await Promise.all([reader, writer])
    if (fromHandler) {
      assert.equal(writeAnswer.status, 503)
      assert.equal((await writeAnswer.json()).outcomeUnknown, true)
    }
    assert.equal(readAnswer.status, 503)
    assert.equal((await readAnswer.json()).outcomeUnknown, true)
    assert.equal((await call(() => {})).status, 429)
  }
  blocked = Promise.withResolvers()
  const started = send('GET')
  const release = await blocked.promise
  const completedPosts = posts
  let write
  let queuedAnswer
  try {
    queuedAnswer = await call(ctx => { ctx.afterResponse(write = send('POST')) })
    assert.equal(posts, completedPosts)
  } finally {
    release()
    await Promise.all([started, write])
  }
  assert.equal(posts, completedPosts + 1)
  blocked = Promise.withResolvers()
  let read
  let finishRead
  try {
    const answer = await call(async () => {
      read = send('GET')
      finishRead = await blocked.promise
    })
    assert.equal(answer.status, 503, 'an observed request is still in flight')
    assert.equal((await answer.json()).outcomeUnknown, true)
  } finally {
    finishRead?.()
    await read
  }
  assert.equal(queuedAnswer.status, 503, 'a registered write can still be queued when the handler answers')
  assert.equal((await queuedAnswer.json()).outcomeUnknown, true)
} finally {
  await settle()
  await pool.destroy()
  await new Promise(resolve => peer.close(resolve))
}
`, compile(), root)
})

test('the binding tracks writes at call time through the global fetch and its replacement', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const fixtureFetch = async (_input, init) => {
  void init?.method
  return new Response(null, { status: 204 })
}
globalThis.fetch = fixtureFetch
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const importedFetch = globalThis.fetch
const call = send => defineFunction('renew', async () => {
  await Promise.resolve()
  await send()
  return new Response(null, { status: 429 })
}).handle(new Request('http://app.example/api/functions/renew', { headers: platformHeaders() }), hostCall())
const write = await call(() => importedFetch(new Request('http://fixture.example', { method: 'POST' })))
assert.equal(write.status, 503)
assert.equal((await write.json()).outcomeUnknown, true)
assert.notEqual(importedFetch, fixtureFetch)
const replacement = (...args) => importedFetch(...args)
globalThis.fetch = replacement
let reads = 0
const [replaced, readOnly] = await Promise.all([
  call(() => fetch('http://fixture.example', { get method() { reads++; return 'POST' } })),
  call(() => fetch('http://fixture.example', { method: 'HEAD' })),
])
assert.equal(replaced.status, 503)
assert.equal((await replaced.json()).outcomeUnknown, true)
assert.equal(readOnly.status, 429)
assert.notEqual(globalThis.fetch, replacement)
assert.equal(reads, 1)
await settle()
`, compile())
})

test('a streaming native HTTP write counts before the outgoing request ends', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import { pathToFileURL } from 'node:url'
globalThis.fetch = async () => new Response(null, { status: 204 })
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
let firstChunk
const peer = createServer((incoming, response) => {
  incoming.once('data', chunk => firstChunk.resolve(chunk.toString()))
  incoming.resume()
  incoming.on('end', () => response.writeHead(204).end())
})
peer.listen(0, '127.0.0.1')
await once(peer, 'listening')
const origin = 'http://127.0.0.1:' + peer.address().port
try {
  for (const typed of [false, true]) {
    firstChunk = Promise.withResolvers()
    let outgoing
    let settled
    const handler = defineFunction('renew', async () => {
      outgoing = request(origin, {
        method: 'POST', headers: { traceparent: '00-' + callId + '-00f067aa0ba902b7-01' },
      }, response => response.resume())
      settled = once(outgoing, 'close')
      outgoing.write('started')
      assert.equal(await firstChunk.promise, 'started')
      assert.equal(outgoing.writableEnded, false)
      if (typed) throw new FunctionProblem(422, 'application.refused', 'Fixture refusal')
      return new Response(null, { status: 429 })
    })
    try {
      const answer = await handler.handle(new Request(origin + '/api/functions/renew', {
        headers: platformHeaders(),
      }), hostCall())
      assert.equal(answer.status, typed ? 422 : 503)
      assert.equal((await answer.json()).outcomeUnknown, true)
    } finally {
      outgoing?.end()
      await settled
    }
  }
} finally {
  await settle()
  await new Promise(resolve => peer.close(resolve))
}
`, compile())
})

test('serializing author problem extras can make the answer uncertain', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import { pathToFileURL } from 'node:url'
const nativeFetch = globalThis.fetch
const sendFetch = Promise.withResolvers()
globalThis.fetch = async (input, init) => {
  if (new URL(input).pathname === '/registry-call-pass') return new Response(null, { status: 204 })
  await sendFetch.promise
  return nativeFetch(input, init)
}
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const seen = []
const peer = createServer((incoming, response) => {
  seen.push(incoming.method)
  incoming.resume()
  incoming.on('end', () => response.writeHead(204).end())
})
peer.listen(0, '127.0.0.1')
await once(peer, 'listening')
const origin = 'http://127.0.0.1:' + peer.address().port
let written
let fetchWrite
let ranWork = false
const actions = [
  ['plain', () => {}],
  ['afterResponse', ctx => ctx.afterResponse(Promise.resolve().then(() => { ranWork = true }))],
  ['write', () => {
    written = new Promise((resolve, reject) => {
      const outgoing = request(origin, { method: 'POST' }, response => response.resume().on('end', resolve))
      outgoing.on('error', reject).end('fixture')
    })
  }],
  ['fetch', () => { fetchWrite = fetch(origin, { method: 'POST' }) }],
]
try {
  const answers = []
  for (const [name, action] of actions) {
    let serializations = 0
    const handler = defineFunction('renew', async (_request, ctx) => {
      throw new FunctionProblem(429, 'application.limited', 'Try again later', {
        examples: [{ toJSON() {
          serializations++
          action(ctx)
          return name
        } }],
      })
    })
    const answer = await handler.handle(new Request(origin + '/api/functions/renew', {
      headers: platformHeaders(),
    }), hostCall())
    const body = await answer.json()
    answers.push([name, answer.status, body.status, body.outcomeUnknown])
    assert.equal(serializations, 1)
    assert.deepEqual(body.examples, [name])
  }
  await written
  assert.deepEqual(seen, ['POST'])
  sendFetch.resolve()
  assert.equal((await fetchWrite).status, 204)
  assert.deepEqual(seen, ['POST', 'POST'])
  assert.equal(ranWork, true)
  assert.deepEqual(answers, [
    ['plain', 429, 429, false], ['afterResponse', 503, 503, true], ['write', 503, 503, true],
    ['fetch', 503, 503, true],
  ])
} finally {
  sendFetch.resolve()
  await Promise.allSettled([written, fetchWrite])
  await new Promise(resolve => peer.close(resolve))
}
`, compile())
})

test('automatic exception reporting hides credentials in production and scrubs development details', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew',
    '--preview-function-secret', 'renew=fixture-secret').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
globalThis.fetch = async () => new Response(null, { status: 204 })
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const secret = ['private', 'fixture', 'value'].join(' ')
const bearer = ['synthetic', 'bearer', 'credential'].join('.')
const userInfo = ['fixture-user', 'fixture-password'].join(':')
const exposed = [secret, encodeURIComponent(secret), pass, bearer, userInfo]
const diagnostic = value => 'fixture exception: ' + value + ' escaped=' + encodeURIComponent(value)
  + ' Bearer ' + bearer + ' ' + pass + ' postgres://' + userInfo + '@db.example/test'
const call = (handler, dev, timeout = '10000') => defineFunction('renew', handler).handle(
  new Request('http://app.example/api/functions/renew', { headers: platformHeaders({ 'registry-call-timeout': timeout }) }),
  hostCall({ secrets: { 'fixture-secret': secret }, ...(dev && { dev: { showErrors: true } }) }),
)
const checks = []
for (const dev of [false, true]) {
  logs.length = 0
  const failed = await call((_request, ctx) => { throw new Error(diagnostic(ctx.secrets['fixture-secret'])) }, dev)
  assert.equal(failed.status, 500)
  const problem = await failed.json()
  assert.equal((await call((_request, ctx) => {
    ctx.afterResponse(Promise.reject(new Error(diagnostic(ctx.secrets['fixture-secret']))))
    return new Response(null, { status: 204 })
  }, dev)).status, 204)
  const streamed = await call((_request, ctx) => new Response(new ReadableStream({
    cancel() { throw new Error(diagnostic(ctx.secrets['fixture-secret'])) },
  })), dev, '50')
  await assert.rejects(streamed.arrayBuffer(), { name: 'TimeoutError' })
  await settle()
  const background = logs.find(line => line.message.startsWith('Work passed to afterResponse failed'))
  const cancellation = logs.find(line => line.message.startsWith("The answer's body did not stop"))
  assert.ok(background && cancellation)
  const serialized = JSON.stringify({ problem, logs })
  checks.push([dev, exposed.some(value => serialized.includes(value)), problem.detail.includes('fixture exception'),
    problem.stack?.includes('fixture exception') ?? false,
    background.message.includes('fixture exception'), cancellation.message.includes('fixture exception')])
}
assert.deepEqual(checks, [
  [false, false, false, false, false, false],
  [true, false, true, true, true, true],
])
`, compile())
})

test('unserializable author problems return a typed failure and release the call', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const releases = []
const work = []
globalThis.fetch = async (url, init) => {
  if (new URL(url).pathname === '/registry-call-pass') releases.push(init.headers['registry-function-status'])
  else peerDispatch(init.method)
  return new Response(null, { status: 204 })
}
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const circular = {}
circular.self = circular
for (const [index, extras] of [{ unsafe: 1n }, { unsafe: circular }, { unsafe: circular }].entries()) {
  const handler = defineFunction('renew', async (_request, ctx) => {
    if (index === 1) ctx.afterResponse(Promise.resolve().then(() => work.push(index)))
    if (index === 2) await fetch('https://outbound.example/', { method: 'POST' })
    throw new FunctionProblem(422, 'application.refused', 'synthetic author detail', extras)
  })
  const answer = await handler.handle(new Request('http://127.0.0.1/api/functions/renew', {
    headers: platformHeaders(),
  }), hostCall())
  assert.equal(answer.status, 500)
  assert.equal(answer.headers.get('content-type'), 'application/problem+json')
  assert.equal(answer.headers.get('registry-call-id'), callId)
  const body = await answer.json()
  assert.deepEqual([body.code, body.traceId, body.outcomeUnknown], ['function.failed', callId, Boolean(index)])
  assert.doesNotMatch(JSON.stringify(body), /synthetic author detail/u)
}
await settle()
assert.deepEqual(work, [1])
assert.deepEqual(releases, ['500', '500', '500'])
`, compiled)
})

test('the binding decodes every caller header emitted by Session', t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew',
    '--preview-public-function', 'find', '--preview-service-function', 'find=licence-registry:breg')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  const fixture = fileURLToPath(new URL('../../../crates/registry-session/tests/fixtures/caller-headers.json', import.meta.url))
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const callers = JSON.parse(await readFile(process.argv[3], 'utf8'))
globalThis.fetch = async () => new Response(null, { status: 204 })
const renew = defineFunction('renew', (_request, ctx) => Response.json(ctx.caller))
const find = defineFunction('find', (_request, ctx) => Response.json(ctx.caller))
for (const [name, { decoded, header }] of Object.entries(callers)) {
  const target = name === 'public' ? find : renew
  const request = new Request('http://127.0.0.1/api/functions/' + target.name, {
    headers: platformHeaders({ 'registry-call-caller': header }),
  })
  const answer = await target.handle(request, hostCall())
  assert.equal(answer.status, 200, name)
  assert.deepEqual(await answer.json(), decoded, name)
}
`, compiled, fixture)
})

test('a function learns the party of its own call from the platform and from nothing else', async t => {
  const { generate, compile, generated } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  const typed = join(generated, 'party-reader.ts')
  writeFileSync(typed, [
    "import type { FunctionContext } from '@registrystack/client/functions'",
    "import './server.js'",
    "export const recipient = (ctx: FunctionContext<'renew'>): string | null => ctx.chosenParty()?.party ?? null",
  ].join('\n'))
  const compiled = compile()
  await t.test('the generated context types the party', () => { compile(typed) })
  const fixture = fileURLToPath(new URL('../../../crates/registry-session/tests/fixtures/acting-for-headers.json', import.meta.url))
  await t.test('the binding reads the header that Session sends', () => runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const { ownName, party } = JSON.parse(await readFile(process.argv[3], 'utf8'))
globalThis.fetch = async () => new Response(null, { status: 204 })
const seen = []
const looks = defineFunction('renew', (_request, ctx) => {
  seen.push({ ...ctx }.chosenParty())
  return Response.json(ctx.caller)
})
const headed = 'registry-call-acting-for'
const forged = { register: 'urn:example:companies', party: '33333333-3333-4333-8333-333333333333' }
const call = (target, headers) => target.handle(new Request(
  'http://127.0.0.1/api/functions/renew?actingFor=' + forged.party, {
    method: 'POST', body: JSON.stringify({ actingFor: forged }),
    headers: platformHeaders({ 'registry-acting-for': forged.party, 'content-type': 'application/json', ...headers }),
  }), hostCall())

// What the form, the address or another header says is never the party.
for (const { decoded, header } of [ownName, party]) {
  const answer = await call(looks, { [headed]: header })
  assert.equal(answer.status, 200)
  assert.deepEqual(await answer.json(), person, 'the caller stays as it was, also in logs')
  const read = seen.pop()
  assert.deepEqual(read, decoded)
  assert.ok(read === null || Object.isFrozen(read))
}

// A platform that does not say leaves a function that does not look as it was,
// and stops one that looks instead of taking the person for the party.
const blind = defineFunction('renew', (_request, ctx) => Response.json(ctx.caller))
const silent = await call(blind, {})
assert.equal(silent.status, 200)
assert.deepEqual(await silent.json(), person)
const unknown = await call(looks, {})
assert.equal(unknown.status, 500)
const problem = await unknown.json()
assert.deepEqual([problem.code, problem.outcomeUnknown], ['function.party-unknown', false])
assert.match(problem.detail, /does not say whether the person chose a party/u)
assert.equal(seen.length, 0)

const ran = defineFunction('renew', () => { throw new Error('ran') })
for (const value of ['', 'null', encode('not json'), encode('party'), encode([]), encode({ party: forged.party }),
  encode({ ...forged, role: 'director' }), encode({ ...forged, party: 7 }), encode({ ...forged, party: '' })]) {
  logs.length = 0
  assert.equal((await call(ran, { [headed]: value })).status, 500, value)
  assert.match(logs[0].message, /call headers/u, value)
}

// Only the page call of a person has a party, whatever the headers say.
const machine = { 'registry-call-caller': encode(machineCaller), [headed]: party.header }
assert.deepEqual(await (await call(blind, machine)).json(), machineCaller)
const refused = await call(looks, machine)
assert.equal(refused.status, 500)
assert.match((await refused.json()).detail, /[Oo]nly a signed-in person's page call/u)
assert.equal(seen.length, 0)
`, compiled, fixture))
})

test('the handler receives valid future via values for person and service callers', async t => {
  const { generate, compile, generated } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew')
  assert.equal(result.status, 0, result.stderr)
  const typed = join(generated, 'future-caller.ts')
  writeFileSync(typed, [
    "import type { Caller } from './server.js'",
    'export function disposition(caller: Caller) {',
    "  if (caller.kind === 'person') return caller.via === 'webhook' ? caller.person.subject : caller.via",
    "  if (caller.kind === 'public') return caller.via",
    "  if (caller.via === 'machine') return caller.clientId",
    "  return caller.via === 'robot' || caller.via === 'schedule' ? caller.via : null",
    '}',
  ].join('\n'))
  const compiled = compile()
  await t.test('the generated type keeps both via unions open', () => { compile(typed) })
  await t.test('the binding preserves valid via tokens and refuses malformed caller shapes', () => runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
globalThis.fetch = async () => new Response(null, { status: 204 })
const handled = []
const renew = defineFunction('renew', (_request, ctx) => {
  handled.push(ctx.caller)
  return Response.json(ctx.caller)
})
const call = caller => renew.handle(new Request('http://127.0.0.1:8080/api/functions/renew', {
  headers: platformHeaders({ 'registry-call-caller': encode(caller) }),
}), hostCall())
for (const caller of [
  { ...machineCaller, via: 'robot' },
  { ...person, via: 'webhook' },
  { ...machineCaller, via: 'schedule' },
]) {
  const answer = await call(caller)
  assert.equal(answer.status, 200)
  assert.deepEqual(await answer.json(), caller)
}
for (const caller of [
  { ...machineCaller, kind: undefined },
  { ...machineCaller, kind: 'SERVICE' },
  { ...machineCaller, clientId: undefined },
  { ...machineCaller, clientId: 7 },
  { ...person, via: '' },
  { ...machineCaller, via: 'some_robot' },
  { ...person, via: 'Webhook' },
  { ...machineCaller, via: 'a'.repeat(65) },
]) assert.equal((await call(caller)).status, 500)
assert.equal(handled.length, 3)
`, compiled))
})

test('the function binding streams successes, bounds errors and stops incomplete uploads', async t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew=licence-registry:breg')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  const setup = callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const request = (options = {}, headers = {}) => new Request('http://127.0.0.1:8080/api/functions/renew', {
  method: 'POST', headers: platformHeaders({ 'registry-call-pass': undefined, 'registry-call-caller': encode(machineCaller), ...headers }),
  duplex: 'half', ...options,
})
const small = hostCall({ limits: { timeoutSeconds: 1, bodyBytes: 4 } })
`
  await t.test('a declared success length at or above bodyBytes arrives intact', () => runScript(setup + String.raw`
for (const length of [4, 5]) {
  const bytes = new Uint8Array([0, 1, 2, 3, 255]).slice(0, length)
  const download = defineFunction('renew', () => new Response(bytes, { headers: { 'content-length': String(length) } }))
  const answer = await download.handle(request(), small)
  assert.equal(answer.status, 200)
  assert.equal(answer.headers.get('registry-call-id'), callId)
  assert.equal(answer.headers.get('content-length'), String(length))
  assert.deepEqual(await answer.bytes(), bytes)
}
`, compiled))
  await t.test('an error answer over bodyBytes returns 503 busy with unknown outcome', () => runScript(setup + String.raw`
const limited = defineFunction('renew', () => new Response(new Uint8Array(5), {
  status: 422, headers: { 'content-length': '5' },
}))
const answer = await limited.handle(request(), small)
assert.equal(answer.status, 503)
assert.equal(answer.headers.get('registry-function-outcome'), 'unknown')
const problem = await answer.json()
assert.deepEqual([problem.code, problem.outcomeUnknown], ['function.busy', true])
assert.deepEqual(logs.map(line => [line.level, line.message]), [
  ['warn', "The function's error answer could not be sent with a known outcome. The answer status was changed to 503."],
])
`, compiled))
  await t.test('bodyBytes bounds the UTF-8 bytes of a thrown FunctionProblem', () => runScript(setup + String.raw`
const refused = defineFunction('renew', () => {
  throw new FunctionProblem(422, 'application.invalid', 'Entrée refusée.')
})
const control = await refused.handle(request(), hostCall())
const size = (await control.bytes()).byteLength
const call = bodyBytes => refused.handle(request(), hostCall({ limits: { timeoutSeconds: 1, bodyBytes } }))
const exact = await call(size)
assert.equal(exact.status, 422)
assert.equal((await exact.json()).code, 'application.invalid')
assert.equal(logs.length, 0)
const oversized = await call(size - 1)
assert.equal(oversized.status, 503)
assert.equal(oversized.headers.get('registry-function-outcome'), 'unknown')
const problem = await oversized.json()
assert.deepEqual([problem.code, problem.outcomeUnknown], ['function.busy', true])
assert.equal(logs.length, 1)
const warning = "The function's error answer could not be sent with a known outcome. The answer status was changed to 503."
assert.ok(logs[0].level === 'warn' && logs[0].message === warning)
`, compiled))
  await t.test('an oversized machine upload is refused before the handler runs', () => runScript(setup + String.raw`
const { functionHostAuthorizer, startFunctionHost } = await import(pathToFileURL(process.argv[3]))
const hostKey = 'synthetic-machine-host-key-0123456789'
let ran = false
const renew = defineFunction('renew', () => { ran = true; return new Response(null) })
const host = await startFunctionHost(new Map([['renew', {
  handle: request => renew.handle(request, small),
  notStarted: renew.notStarted,
}]]), {
  authorize: functionHostAuthorizer(hostKey), machineOnly: new Set(), machineFunctions: new Set(['renew']),
  functionLimits: { renew: { ...small.limits, concurrency: { perCaller: 1, total: 1 } } },
})
try {
  const answer = await fetch(host.origin + '/functions/renew', {
    method: 'POST', body: '12345', headers: { ...platformHeaders({ 'registry-call-caller': encode(machineCaller) }),
      'x-registry-preview-function': hostKey, 'x-registry-preview-machine': '1' },
  })
  assert.equal(answer.status, 413)
  const problem = await answer.json()
  assert.deepEqual([problem.code, problem.traceId, problem.outcomeUnknown, ran],
    ['function.body-too-large', answer.headers.get('registry-call-id'), false, false])
} finally {
  await host.close()
}
`, compiled, join(root, 'preview', 'host.mjs')))
  await t.test('an upload cancelled by the timer never reaches the handler', () => runScript(setup + String.raw`
let ran = false
let cancelled = false
const limited = defineFunction('renew', () => { ran = true; return new Response(null) })
const started = Date.now()
const now = Date.now
Date.now = () => started
try {
  const answer = await limited.handle(request({ body: new ReadableStream({
    start(stream) { stream.enqueue(new Uint8Array([1])) },
    cancel() { cancelled = true },
  }) }, { 'registry-call-timeout': '20' }), small)
  assert.equal(answer.status, 503)
  assert.equal(answer.headers.get('retry-after'), '1')
  assert.deepEqual([(await answer.json()).outcomeUnknown, cancelled, ran], [false, true, false])
} finally {
  Date.now = now
}
`, compiled))
  await t.test('an aborted upload never reports a handler failure', () => runScript(setup + String.raw`
let ran = false
const abort = new AbortController()
const limited = defineFunction('renew', () => { ran = true; return new Response(null) })
const pending = limited.handle(request({
  body: new ReadableStream({ start() {} }), signal: abort.signal,
}), small)
abort.abort()
const answer = await pending
assert.equal(answer.status, 503)
assert.equal(answer.headers.get('registry-call-id'), callId)
assert.equal(answer.headers.get('content-type'), 'application/problem+json')
assert.equal(answer.headers.get('retry-after'), '1')
const problem = await answer.json()
assert.deepEqual([problem.code, problem.status, problem.outcomeUnknown], ['function.not-started', 503, false])
assert.deepEqual([logs, ran], [[], false])
`, compiled))
  await t.test('a completed upload still has to leave time on the monotonic clock', () => runScript(setup + String.raw`
let ran = false
const limited = defineFunction('renew', () => { ran = true; return new Response(null, { status: 204 }) })
let tick = performance.now()
const now = Date.now
const wall = now()
Date.now = () => wall
Object.defineProperty(performance, 'now', { value: () => tick, configurable: true })
try {
  let upload
  const pending = limited.handle(request({
    body: new ReadableStream({ start(stream) { upload = stream } }),
  }, { 'registry-call-timeout': '1000' }), small)
  tick += 1001
  upload.enqueue(new Uint8Array([1]))
  upload.close()
  const answer = await pending
  assert.equal(answer.status, 503)
  assert.deepEqual([(await answer.json()).code, ran], ['function.timeout', false])
} finally {
  Date.now = now
  delete performance.now
}
`, compiled))
  await t.test('the upload and the handler share the original cancellation signal', () => runScript(setup + String.raw`
const abort = new AbortController()
const entered = Promise.withResolvers()
const finish = Promise.withResolvers()
const limited = defineFunction('renew', async (incoming, ctx) => {
  assert.equal(await incoming.text(), 'four')
  entered.resolve()
  await finish.promise
  return Response.json([incoming.signal.aborted, ctx.signal.aborted])
})
const pending = limited.handle(request({
  body: new ReadableStream({
    start(stream) { stream.enqueue(new TextEncoder().encode('four')); stream.close() },
  }), signal: abort.signal,
}), small)
await Promise.race([entered.promise, pending.then(answer => assert.fail('Handler never started: ' + answer.status))])
abort.abort()
finish.resolve()
assert.deepEqual(await (await pending).json(), [true, true])
`, compiled))
})

test('the function binding waits for the first chunk of a declared stream', async t => {
  const { generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew=licence-registry:breg')
  assert.equal(result.status, 0, result.stderr)
  const compiled = compile()
  const runStream = (script: string) => runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { mock } from 'node:test'
import { pathToFileURL } from 'node:url'
const releases = []
let productDoor
globalThis.fetch = async (url, init) => {
  if (init.method === 'GET' && new URL(url).pathname === '/products/licence-registry/v1/records/licences') {
    return productDoor()
  }
  const headers = new Headers(init.headers)
  releases.push({
    release: init.method === 'DELETE' && new URL(url).pathname === '/registry-call-pass',
    status: headers.get('registry-function-status'),
    ended: headers.get('registry-function-answer-ended'),
  })
  return new Response(null, { status: 204 })
}
const { defineFunction } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
// The request reaches the host with 1,500 ms of its first-byte budget left.
const limits = { timeoutSeconds: 2, bodyBytes: 1048576, stream: { idleSeconds: 3, maximumSeconds: 8, productCalls: false } }
const call = (handler, callLimits = limits, signal) => defineFunction('renew', handler).handle(
  new Request('https://app.example/api/functions/renew', {
    headers: platformHeaders({ 'registry-call-timeout': '1500' }), signal,
  }), hostCall({ limits: callLimits }))
const turn = () => new Promise(resolve => setImmediate(resolve))
async function expectRelease(status, ended) {
  await turn()
  assert.equal(releases.length, 1, 'Expected exactly one release.')
  const sent = releases.shift()
  assert.ok(sent.release, 'Expected the pass release request.')
  assert.ok(sent.status === String(status), 'The release must report the status sent.')
  assert.ok(sent.ended === ended, 'The release must report ' + ended + '.')
}
async function openStream(work, callLimits = limits) {
  const caller = new AbortController()
  const cancellations = []
  let signal, source, licences
  const answer = await call((_request, ctx) => {
    signal = ctx.signal
    licences = ctx.asCaller.licences
    if (work) ctx.afterResponse(work)
    return new Response(new ReadableStream({
      start(controller) { source = controller; controller.enqueue(Uint8Array.of(1)) },
      cancel(reason) { cancellations.push(reason) },
    }))
  }, callLimits, caller.signal)
  assert.equal(answer.status, 200)
  const reader = answer.body.getReader()
  assert.ok((await reader.read()).value?.[0] === 1)
  return { caller, reader, signal, source, cancellations, licences }
}
const timesOut = pending => pending.then(() => false, error => error?.name === 'TimeoutError')
async function expectCut(stream, timedOut) {
  await turn()
  assert.ok(stream.signal.aborted, 'The cut must abort the function signal.')
  assert.equal(stream.cancellations.length, 1)
  assert.ok(stream.cancellations[0]?.name === 'TimeoutError')
  assert.ok(await timedOut, 'The answer must error instead of ending cleanly.')
  const diagnostic = logs.shift()
  if (diagnostic) assert.ok(diagnostic.level === 'error' && /deadline|idle|maximum/iu.test(diagnostic.message))
}
const guard = setTimeout(() => assert.fail('The binding did not settle.'), 60_000)
const start = Date.now()
mock.timers.enable({ apis: ['Date', 'setTimeout'], now: start })
Object.defineProperty(performance, 'now', { value: () => Date.now() - start, configurable: true })
try {
  ${script}
  await turn()
  assert.equal(logs.length, 0)
} finally {
  delete performance.now
  mock.timers.reset()
  clearTimeout(guard)
}
`, compiled)
  await t.test('late_first_chunk_is_504_and_nothing_was_sent', () => runStream(String.raw`
const pending = call(() => new Response(new ReadableStream(), { headers: { 'content-disposition': 'attachment' } }))
await turn()
mock.timers.tick(1_499)
const sent = await Promise.race([pending.then(() => true), turn().then(() => false)])
assert.equal(sent, false, 'The binding sent an answer before the first chunk.')
mock.timers.tick(1)
const answer = await pending
assert.equal(answer.status, 504)
assert.ok(!answer.headers.has('content-disposition'))
const problem = await answer.json().catch(() => assert.fail('The timeout problem was incomplete.'))
assert.ok(problem.code === 'function.timeout' && problem.status === 504 && problem.outcomeUnknown === false)
await turn()
assert.equal(logs.length, 1)
const diagnostic = logs.shift()
assert.ok(diagnostic.level === 'error' && diagnostic.message === "The function did not answer by the call's deadline.")
`))
  await t.test('deadline_and_time_left_follow_the_running_clock', () => runStream(String.raw`
let context, source
const pending = call((_request, ctx) => {
  context = ctx
  return new Response(new ReadableStream({ start(controller) { source = controller } }))
})
await turn()
const clock = () => [context.deadline.getTime() - start, context.timeLeft()]
assert.deepEqual(clock(), [1_500, 1_500])
mock.timers.tick(500)
assert.deepEqual(clock(), [1_500, 1_000])
source.enqueue(Uint8Array.of(1))
const answer = await pending
assert.equal(answer.status, 200)
assert.deepEqual(clock(), [7_500, 7_000])
mock.timers.tick(250)
assert.deepEqual(clock(), [7_500, 6_750])
source.close()
assert.equal((await answer.bytes()).byteLength, 1)
`))
  await t.test('signal_survives_the_first_byte_deadline_of_a_started_stream', () => runStream(String.raw`
let signal, source
const answer = await call((_request, ctx) => {
  signal = ctx.signal
  return new Response(new ReadableStream({
    start(controller) { source = controller; controller.enqueue(Uint8Array.of(1)) },
  }))
})
const reader = answer.body.getReader()
assert.ok((await reader.read()).value?.[0] === 1)
mock.timers.tick(2_000)
await turn()
assert.equal(signal.aborted, false)
source.enqueue(Uint8Array.of(2))
source.close()
assert.ok((await reader.read()).value?.[0] === 2)
assert.equal((await reader.read()).done, true)
`))
  await t.test('product_call_after_timeout_without_product_calls_is_refused_call_ended', () => runStream(String.raw`
const list = licences => licences.list('licence', { accessProfile: 'licence-officer' })
async function expectRefusal(licences, status, callEnded) {
  const error = await list(licences).then(() => undefined, reason => reason)
  assert.ok(error?.status === status, 'The client must reject with the door status.')
  assert.equal(error.code === 'session.call-ended', callEnded, 'Only the marked call-ended refusal should carry its code.')
}
let attempts = 0
const refusal = (kind, title, status, marked = true) => () => {
  attempts++
  return Response.json({
    type: 'https://id.registrystack.org/problems/registry-platform/session/' + kind, title, status, code: 'session.' + kind,
  }, { status, headers: { 'content-type': 'application/problem+json', ...(marked && { 'registry-session-answer': '1' }) } })
}
productDoor = refusal('call-ended', 'Call ended', 403)
for (const timeoutSeconds of [2, 3]) {
  attempts = 0
  const { reader, source, signal, licences } = await openStream(undefined, { ...limits, timeoutSeconds })
  mock.timers.tick(1_501)
  await turn()
  assert.equal(signal.aborted, false)
  assert.equal(logs.length, 0)
  for (let attempt = 1; attempt <= 2; attempt++) {
    await expectRefusal(licences, 403, true)
    assert.equal(attempts, attempt, 'Each attempt must reach the product door.')
    assert.equal(logs.length, 1)
  }
  const diagnostic = logs.shift()
  assert.ok(diagnostic.level === 'error' && diagnostic.function === 'renew' && diagnostic.callId === callId)
  assert.ok(diagnostic.message ===
    'The call pass ended after limits.timeoutSeconds (' + timeoutSeconds + ' s), so this product call was refused. ' +
    'Declare limits.stream.productCalls: true to call a product for the whole stream.')
  assert.equal(signal.aborted, false)
  assert.equal(releases.length, 0)
  source.enqueue(Uint8Array.of(2))
  source.close()
  assert.ok((await reader.read()).value?.[0] === 2)
  assert.ok((await reader.read()).done)
  await expectRelease(200, 'completed')
}

// Without a stream the same refusal still maps to the function's ordinary timeout.
const ordinary = await call(async (_request, ctx) => {
  await list(ctx.asCaller.licences)
  return new Response(null, { status: 204 })
}, { timeoutSeconds: limits.timeoutSeconds, bodyBytes: limits.bodyBytes })
assert.equal(ordinary.status, 504)
assert.ok((await ordinary.json()).code === 'function.timeout')
await expectRelease(504, 'completed')
assert.equal(logs.length, 0)

// Neither a product imitating the door nor a session expiry warrants the advice.
const { reader, source, licences } = await openStream()
mock.timers.tick(1_501)
attempts = 0
productDoor = refusal('call-ended', 'Call ended', 403, false)
await expectRefusal(licences, 403, false)
productDoor = refusal('expired', 'Session expired', 401)
await expectRefusal(licences, 401, false)
assert.equal(attempts, 2)
source.close()
assert.ok((await reader.read()).done)
await expectRelease(200, 'completed')
`))
  await t.test('only the verified door response carries a typed call-ended refusal', () => runStream(String.raw`
const { RegistryError, Transport } = await import(new URL('../node_modules/@registrystack/client/dist/core.js',
  pathToFileURL(process.argv[2] + '/')))
const problem = { type: 'https://id.registrystack.org/problems/registry-platform/session/call-ended',
  code: 'session.call-ended', status: 403 }
const reply = (extra = {}, media = 'application/problem+json') => Response.json({ ...problem, ...extra }, {
  status: 403, headers: { 'content-type': media, 'registry-session-answer': '1' },
})
for (const token of [undefined, () => pass]) {
  const client = new Transport({ baseUrl: 'https://app.example', token, fetch: async () => reply() })
  await assert.rejects(client.call({ method: 'GET', path: '/records', responses: {} }),
    error => error instanceof RegistryError && error.status === 403 && error.code === undefined)
}
const { reader, source, licences } = await openStream()
const list = () => licences.list('licence', { accessProfile: 'licence-officer' })
productDoor = () => reply({ detail: 'Extra detail', traceId: callId, extra: true })
await assert.rejects(list(), error => error instanceof RegistryError && error.kind === 'refused'
  && error.code === problem.code && error.status === 403 && !error.outcomeUnknown
  && error.detail === undefined && error.traceId === undefined && error.problem?.extra === undefined)
for (const response of [
  reply({ type: 'about:blank' }), reply({ status: 401 }), reply({ code: 'session.expired' }),
  reply({}, 'application/json'), reply({ detail: 'x'.repeat(4096) }), reply({ extra: { value: pass } }),
]) {
  productDoor = () => response
  await assert.rejects(list(), error => error instanceof RegistryError && error.status === 403
    && error.code === undefined && !JSON.stringify(error).includes(pass))
}
source.close()
assert.ok((await reader.read()).done)
await expectRelease(200, 'completed')
`))
  await t.test('stream_answer_carries_x_accel_buffering_no_unless_set', () => runStream(String.raw`
for (const [headers, expected] of [[{}, 'no'], [{ 'X-Accel-Buffering': 'yes' }, 'yes']]) {
  const answer = await call(() => new Response(Uint8Array.of(1), { headers }))
  assert.equal(answer.status, 200)
  assert.ok(answer.headers.get('x-accel-buffering') === expected)
  assert.equal((await answer.bytes()).byteLength, 1)
}
const empty = await call(() => new Response(null, { status: 204 }))
assert.equal(empty.status, 204)
assert.ok(empty.body === null)
`))
  await t.test('idle_gap_cuts_the_stream_and_reports_idle', () => runStream(String.raw`
for (const slow of ['producer', 'reader']) {
  const stream = await openStream()
  const { reader, source } = stream
  mock.timers.tick(2_000)
  source.enqueue(Uint8Array.of(2))
  assert.ok((await reader.read()).value?.[0] === 2)
  // A pending read and a chunk waiting for a reader must both time out.
  const pending = timesOut(slow === 'producer' ? reader.read() : reader.closed)
  mock.timers.tick(2_999)
  if (slow === 'reader') source.enqueue(Uint8Array.of(3))
  await turn()
  assert.equal(stream.signal.aborted, false)
  assert.equal(releases.length, 0)
  mock.timers.tick(1)
  await expectCut(stream, pending)
  await expectRelease(200, 'idle')
}
`))
  await t.test('total_clock_cuts_the_stream_and_reports_max', () => runStream(String.raw`
const stream = await openStream()
// Keep resetting idle. The total still expires 7,500 ms after arrival.
for (const gap of [2_000, 2_000, 2_000, 1_499]) {
  mock.timers.tick(gap)
  stream.source.enqueue(Uint8Array.of(2))
  assert.ok((await stream.reader.read()).value?.[0] === 2)
}
assert.equal(stream.signal.aborted, true, 'The function gets advance notice of the total deadline.')
assert.equal(releases.length, 0)
const pending = timesOut(stream.reader.read())
mock.timers.tick(1)
await expectCut(stream, pending)
await expectRelease(200, 'max')
`))
  await t.test('after_response_runs_after_the_stream_ends_however_it_ended', () => runStream(String.raw`
for (const ended of ['completed', 'idle', 'caller-gone']) {
  const work = Promise.withResolvers()
  const stream = await openStream(work.promise)
  mock.timers.tick(2_000)
  await turn()
  assert.equal(releases.length, 0)
  if (ended === 'completed') {
    stream.source.close()
    assert.ok((await stream.reader.read()).done)
  } else if (ended === 'idle') {
    const pending = timesOut(stream.reader.read())
    mock.timers.tick(1_000)
    await expectCut(stream, pending)
  } else {
    stream.caller.abort()
    await turn()
    assert.ok(stream.signal.aborted)
    assert.equal(stream.cancellations.length, 1)
  }
  await turn()
  assert.equal(releases.length, 0, 'The binding must wait for afterResponse work.')
  work.resolve()
  await expectRelease(200, ended)
}
`))
  await t.test('error_answer_of_a_streaming_function_is_read_whole', () => runStream(String.raw`
const small = { ...limits, bodyBytes: 2 }
let source
const pending = call(() => new Response(new ReadableStream({
  start(controller) { source = controller; controller.enqueue(Uint8Array.of(1)) },
}), { status: 422 }), small)
await turn()
assert.equal(await Promise.race([pending.then(() => true), turn().then(() => false)]), false)
source.enqueue(Uint8Array.of(2))
source.close()
const answer = await pending
assert.equal(answer.status, 422)
const bytes = await answer.bytes()
assert.ok(bytes.length === 2 && bytes[0] === 1 && bytes[1] === 2)
await expectRelease(422, 'completed')

for (const mode of ['declared', 'read', 'stalled']) {
  const headers = mode === 'declared' ? { 'content-length': '3' } : {}
  const pending = call(() => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(Uint8Array.of(1))
      if (mode === 'read') controller.enqueue(Uint8Array.of(2, 3))
      if (mode !== 'stalled') controller.close()
    },
  }), { status: 400, headers }), small)
  await turn()
  if (mode === 'stalled') mock.timers.tick(1_500)
  const answer = await pending
  assert.equal(answer.status, 503)
  assert.ok(answer.headers.get('registry-function-outcome') === 'unknown')
  const problem = await answer.json().catch(() => assert.fail('The busy problem was incomplete.'))
  assert.ok(problem.code === 'function.busy' && problem.outcomeUnknown === true)
  const warning = logs.shift()
  assert.ok(warning?.level === 'warn' && warning.message.startsWith("The function's error answer could not be sent"))
  await expectRelease(503, mode === 'stalled' ? 'timeout' : 'completed')
}
`))
  await t.test('release_names_the_first_cause', () => runStream(String.raw`
const ordinary = { timeoutSeconds: limits.timeoutSeconds, bodyBytes: limits.bodyBytes }
const empty = await call(() => new Response(null, { status: 204 }), ordinary)
assert.equal(empty.status, 204)
await expectRelease(204, 'completed')
const plain = await openStream(undefined, ordinary)
const pending = timesOut(plain.reader.read())
mock.timers.tick(1_500)
await expectCut(plain, pending)
await expectRelease(200, 'timeout')

const late = call(() => new Response(new ReadableStream()))
await turn()
mock.timers.tick(1_500)
const timeout = await late
assert.equal(timeout.status, 504)
await timeout.bytes()
assert.ok(logs.shift()?.level === 'error')
await expectRelease(504, 'timeout')

const cancelled = await openStream()
await cancelled.reader.cancel()
await turn()
assert.ok(cancelled.signal.aborted)
assert.equal(cancelled.cancellations.length, 1)
await expectRelease(200, 'caller-gone')

// A later disconnect and the cap on afterResponse work cannot replace a body failure.
const work = Promise.withResolvers()
const failed = await openStream(work.promise)
const failure = new Error('fixture stream failure')
failed.source.error(failure)
await assert.rejects(failed.reader.read(), error => error === failure)
failed.caller.abort()
mock.timers.tick(7_499)
await turn()
assert.equal(releases.length, 0)
mock.timers.tick(1)
await expectRelease(200, 'failed')
work.resolve()
await turn()
assert.equal(releases.length, 0)
`))
})

test('a function gets a typed client per declared product and its own secrets, and its call ends after its afterResponse work', t => {
  const { generated, generate, compile } = previewProject(t)
  const result = generate('--author-profile', 'licences=licence-holder', '--products', 'casework',
    '--preview-function', 'review-queue=licence-registry:breg,review:casework', '--preview-function', 'other=review:casework',
    '--preview-function-secret', 'other=token')
  assert.equal(result.status, 0, result.stderr)
  // The page entry stays on the register alone. Only the function binding gains Casework.
  assert.doesNotMatch(readFileSync(join(generated, 'service.ts'), 'utf8'), /products\/casework/u)
  assert.match(readFileSync(join(generated, 'server.ts'), 'utf8'), /products\/casework/u)
  const compiled = compile()
  const socketDirectory = mkdtempSync(join(tmpdir(), 'registry-door-'))
  t.after(() => rmSync(socketDirectory, { recursive: true, force: true }))
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const generated = pathToFileURL(process.argv[2] + '/')
const calls = []
globalThis.fetch = async (url, init = {}) => {
  const target = new URL(String(url))
  calls.push([init.method ?? 'GET', target.pathname + target.search, new Headers(init.headers).get('authorization')])
  if (init.method === 'DELETE') return new Response(null, { status: 204 })
  if (target.searchParams.get('hold') === 'yes') {
    await new Promise((_resolve, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason), { once: true }))
  }
  if (target.pathname.startsWith('/products/licence-registry/')) return Response.json({ items: [], pageInfo: { nextCursor: null } })
  return Response.json({ items: [], nextCursor: null })
}
const { defineFunction } = await import(new URL('server.js', generated))
const request = (name, overrides = {}) => new Request('http://127.0.0.1:8080/api/functions/' + name, {
  method: 'POST', body: '{}', headers: platformHeaders(overrides),
})
let backgroundDone
const background = new Promise(resolve => { backgroundDone = resolve })
const queue = defineFunction('review-queue', async (_request, ctx) => {
  await ctx.asCaller.casework.call('listReviewResults', { query: { accessProfile: 'permit-officer' } })
  // Work that goes on after the answer still reaches the products as the caller.
  ctx.afterResponse((async () => {
    await new Promise(resolve => setTimeout(resolve, 50))
    await ctx.asCaller.licences.list('licence', { accessProfile: 'licence-officer' })
    backgroundDone()
  })())
  ctx.afterResponse(Promise.reject(new Error('synthetic background failure')))
  return Response.json({ ok: true })
})
const answer = await queue.handle(request('review-queue'), hostCall())
assert.equal(answer.status, 200, await answer.clone().text())
await answer.arrayBuffer()
// The answer comes before the afterResponse work, and the call ends only once that work settles.
assert.ok(!calls.some(([method]) => method === 'DELETE'))
await background
await settle()
assert.deepEqual(calls, [
  ['GET', '/products/review/v1/review-results?accessProfile=permit-officer', 'Bearer ' + pass],
  ['GET', '/products/licence-registry/v1/records/licences?accessProfile=licence-officer', 'Bearer ' + pass],
  ['DELETE', '/registry-call-pass', 'Bearer ' + pass],
])
assert.deepEqual(logs, [{ level: 'error', function: 'review-queue', callId,
  message: 'Work passed to afterResponse failed.' }])
logs.length = 0

// Each function has only the clients of its own products and only its own secrets.
const other = defineFunction('other', (_request, ctx) => Response.json({ members: Object.keys(ctx.asCaller), secrets: ctx.secrets }))
assert.deepEqual(await (await other.handle(request('other'), hostCall({ secrets: { token: 'other-secret' } }))).json(),
  { members: ['casework'], secrets: { token: 'other-secret' } })

// Count actual chunks, including when the handler would leave the request unread.
let handled = 0
const limited = defineFunction('review-queue', async request => {
  handled++
  return new Response(await request.text())
})
const input = chunks => new Request('http://127.0.0.1:8080/api/functions/review-queue', {
  method: 'POST', headers: platformHeaders(), duplex: 'half',
  body: new ReadableStream({ start(controller) {
    for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk))
    controller.close()
  } }),
})
const small = hostCall({ limits: { timeoutSeconds: 10, bodyBytes: 4 } })
assert.equal(await (await limited.handle(input(['é', 'ab']), small)).text(), 'éab')
const tooLarge = await limited.handle(input(['é', 'abc']), small)
assert.deepEqual([tooLarge.status, (await tooLarge.json()).code, handled], [413, 'function.body-too-large', 1])
await settle()
calls.length = 0
logs.length = 0

// The signal aborts a margin before the deadline, every product call still running stops then, and
// a handler that has not answered by the deadline gets a 504 in its place.
let aborted
const slow = defineFunction('review-queue', async (_request, ctx) => {
  await assert.rejects(ctx.asCaller.casework.call('listReviewResults', { query: { accessProfile: 'permit-officer', hold: 'yes' } }))
  aborted = ctx.timeLeft()
  return new Promise(() => {})
})
const startedAt = performance.now()
const late = await slow.handle(request('review-queue', { 'registry-call-timeout': '900' }), hostCall({ limits: { timeoutSeconds: 1, bodyBytes: 2 } }))
assert.ok(performance.now() - startedAt >= 890 && performance.now() - startedAt < 5_000)
assert.ok(aborted > 0 && aborted <= 110, String(aborted))
assert.equal(late.status, 504)
const timedOut = await late.json()
assert.deepEqual([timedOut.code, timedOut.traceId, timedOut.outcomeUnknown], ['function.timeout', callId, false])
assert.deepEqual(logs.map(line => line.message), ["The function did not answer by the call's deadline."])
logs.length = 0

// An answer whose body has not ended by the deadline is cut there: the body errors and the call
// ends then, so the host never waits on it.
await settle()
calls.length = 0
const endless = defineFunction('review-queue', () => new Response(new ReadableStream({
  start(controller) { controller.enqueue(new TextEncoder().encode('first')) },
}), { headers: { 'content-type': 'text/plain' } }))
const cutStartedAt = performance.now()
const cut = await endless.handle(request('review-queue', { 'registry-call-timeout': '900' }),
  hostCall({ limits: { timeoutSeconds: 1, bodyBytes: 2 } }))
assert.equal(cut.status, 200)
const cutReader = cut.body.getReader()
assert.equal(new TextDecoder().decode((await cutReader.read()).value), 'first')
const cutError = await Promise.race([
  cutReader.read().then(() => new Error('The body went on past the deadline.'), error => error),
  new Promise(resolve => setTimeout(resolve, 10_000, new Error('The body was not cut at the deadline.'))),
])
assert.equal(cutError.name, 'TimeoutError', cutError.message)
const cutAfter = performance.now() - cutStartedAt
assert.ok(cutAfter >= 890 && cutAfter < 10_000, String(cutAfter))
await settle()
assert.deepEqual(calls, [['DELETE', '/registry-call-pass', 'Bearer ' + pass]])
assert.deepEqual(logs.map(line => line.message), ["The function's answer did not end by the call's deadline."])
logs.length = 0

// A body that ends in time reaches the caller byte for byte, in the chunks the function wrote.
const bytes = Uint8Array.from({ length: 70_000 }, (_, index) => index % 251)
const chunked = defineFunction('review-queue', () => new Response(new ReadableStream({
  start(controller) {
    for (const [start, end] of [[0, 1], [1, 40_000], [40_000, 70_000]]) controller.enqueue(bytes.slice(start, end))
    controller.close()
  },
})))
assert.deepEqual(new Uint8Array(await (await chunked.handle(request('review-queue'), hostCall())).arrayBuffer()), bytes)
await settle()

// The internal door may be a Unix socket.
const socket = join(process.argv[3], 'door.sock')
const reached = []
const door = createServer((incoming, outgoing) => {
  reached.push([incoming.method, incoming.url, incoming.headers.authorization, incoming.headers['registry-function-authority']])
  if (incoming.method === 'DELETE') return outgoing.writeHead(204).end()
  outgoing.writeHead(200, { 'content-type': 'application/json' }).end('{"items":[],"nextCursor":null}')
})
await new Promise(resolve => door.listen(socket, resolve))
try {
  const viaSocket = defineFunction('other', async (_request, ctx) => {
    await ctx.asCaller.casework.call('listReviewResults', { query: { accessProfile: 'permit-officer' } })
    return new Response(null, { status: 204 })
  })
  assert.equal((await viaSocket.handle(request('other'), hostCall({ productsUrl: 'unix:' + socket }))).status, 204)
  await settle()
} finally {
  await new Promise(resolve => door.close(resolve))
}
assert.deepEqual(reached, [
  ['GET', '/products/review/v1/review-results?accessProfile=permit-officer', 'Bearer ' + pass, 'caller'],
  ['DELETE', '/registry-call-pass', 'Bearer ' + pass, undefined],
])
`, compiled, socketDirectory)
})

test('a public function can use Booking under service authority but cannot send or generate documents', () => {
  const binding = (product: string) => generatePreviewFunctionBinding({
    registers: {}, products: [product],
    functions: { show: { page: false, public: true, products: {}, serviceProducts: { counter: product } } },
  })
  assert.match(binding('booking'), /"counter":\{"kind":"booking","member":"booking","client":"booking"\}/u)
  for (const product of ['notifications', 'document-generation', 'flow']) {
    assert.throws(() => binding(product), /BReg or Booking only/u)
  }
})

test('declared function references select typed clients for every callable product', t => {
  const { generated, generate, compile } = previewProject(t)
  const adapter = fileURLToPath(new URL('../../../products/adapter/examples/breg-govstack', import.meta.url))
  const registers = ['--register', 'civilRecords=' + join(generated, '../project'),
    '--route-prefix', 'civilRecords=/registry/civil-records',
    '--register', 'adapter=' + adapter, '--route-prefix', 'adapter=/registry/adapter']
  const products = ['licence-registry:breg', 'civil-records:breg', 'adapter:adapter', 'document-generation:document-generation',
    'notifications:notifications', 'booking:booking', 'evidence:evidence',
    'casework:casework', 'documents:documents']
  // Flow takes no token of a person, so a function reaches it with its service role.
  const flows = ['permit-renewal:flow', 'import_permit:flow']
  const result = generate(...registers, '--products', 'document-generation,notifications,booking,evidence,casework,documents,flow',
    '--preview-function', 'process=' + products.join(','), '--preview-service-function', 'process=' + flows.join(','))
  assert.equal(result.status, 0, result.stderr)
  const entry = join(generated, 'process.ts')
  writeFileSync(entry, [
    "import { defineFunction } from './server.js'",
    "import { createRegistryClient } from './service.js'",
    "export const pageTypes = () => {",
    "const page = createRegistryClient()",
    "// @ts-expect-error Document Generation is server-only",
    "void page.documentGeneration",
    "// @ts-expect-error Notifications is server-only",
    "void page.notifications",
    "// @ts-expect-error this register preview installs both Flow projects only on the service function",
    "void page.flow",
    "// @ts-expect-error Adapter is server-only",
    "void page.adapter",
    "// @ts-expect-error Registry metadata is server-only",
    "void page.licences.registryMetadata",
    "}",
    "export const process = defineFunction('process', async (_request, { asCaller, asService }) => {",
    "  await Promise.allSettled([",
    "    asCaller.licences.list('licence', { accessProfile: 'licence-officer' }),",
    "    asCaller.civilRecords.list('licence', { accessProfile: 'licence-officer' }),",
    "    asCaller.civilRecords.registryMetadata(),",
    "    asCaller.adapter.call('getCallerCapabilities'),",
    "    asCaller.documentGeneration.call('getV1DocumentTypes'),",
    "    asCaller.notifications.call('getReady'),",
    "    asCaller.booking.call('describeBooking'),",
    "    asCaller.evidence.call('getEvidenceJwks'),",
    "    asCaller.casework.call('listReviewResults'),",
    "    asCaller.documents.listDocumentsPage(),",
    "    asService.permitRenewal.call('getCapabilities'),",
    "    asService.import_permit.call('getCapabilities'),",
    "  ])",
    "  return new Response(null, { status: 204 })",
    "})",
  ].join('\n'))
  const compiled = compile(entry)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const references = []
globalThis.fetch = async (url, init) => {
  const [, door, reference] = new URL(url).pathname.split('/')
  if (init.method !== 'DELETE') {
    assert.equal(door, 'products')
    assert.equal(new Headers(init.headers).get('authorization'), 'Bearer ' + pass)
    const path = new URL(url).pathname
    references.push(path.endsWith('/v1/registry') ? init.method + ' ' + path : reference)
  }
  return new Response(null, { status: 503 })
}
const { process } = await import(new URL('process.js', pathToFileURL(globalThis.process.argv[2] + '/')))
const answer = await process.handle(new Request('http://127.0.0.1:8080/api/functions/process', { headers: platformHeaders() }), hostCall())
assert.equal(answer.status, 204)
assert.deepEqual(references.sort(), JSON.parse(globalThis.process.argv[3]).sort())
`, compiled, JSON.stringify([...products, ...flows].map(entry => entry.split(':')[0]).concat('GET /products/civil-records/v1/registry')))
})

// Generate a short-lived certificate for loopback HTTPS only.
function loopbackTls(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'registry-loopback-tls-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const key = join(dir, 'key.pem')
  const cert = join(dir, 'cert.pem')
  const run = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1'], { encoding: 'utf8' })
  assert.equal(run.status, 0, run.stderr)
  return [key, cert]
}

test('CONNECT proxy tunnels are transparent and an Upgrade is a potential write', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import * as https from 'node:https'
import { readFileSync } from 'node:fs'
import { connect } from 'node:net'
import { pathToFileURL } from 'node:url'
import { Agent, ProxyAgent, setGlobalDispatcher, upgrade } from 'undici'

const key = readFileSync(process.argv[3])
const cert = readFileSync(process.argv[4])
const methods = []
let received, release
const peer = https.createServer({ key, cert }, (incoming, response) => {
  methods.push(incoming.method)
  const reply = () => response.writeHead(204).end()
  if (incoming.method === 'POST') {
    release = reply
    received.resolve()
  } else reply()
})
peer.on('upgrade', (_request, socket) => {
  socket.end('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: fixture\r\n\r\n')
})
const releaseHost = createServer((_request, response) => response.writeHead(204).end())
const tunnels = []
const tunnelSockets = new Set()
const proxy = createServer()
proxy.on('connect', (incoming, client, head) => {
  tunnels.push(incoming.url)
  assert.equal(incoming.url, '127.0.0.1:' + peer.address().port)
  const upstream = connect(peer.address().port, '127.0.0.1', () => {
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    upstream.write(head)
    upstream.pipe(client).pipe(upstream)
  })
  tunnelSockets.add(client)
  client.on('close', () => {
    tunnelSockets.delete(client)
    upstream.destroy()
  })
  upstream.on('close', () => client.destroy())
})
for (const server of [peer, proxy, releaseHost]) await once(server.listen(0, '127.0.0.1'), 'listening')
const productsUrl = '127.0.0.1:' + releaseHost.address().port
const target = '127.0.0.1:' + peer.address().port
const origin = 'https://' + target
const proxyUrl = 'http://127.0.0.1:' + proxy.address().port
const direct = new Agent()
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const call = handler => defineFunction('renew', handler).handle(new Request(origin + '/api/functions/renew', {
  headers: platformHeaders(),
}), hostCall({ productsUrl }))
try {
  const results = []
  for (const transport of ['fetch', 'https']) {
    for (const mode of ['plain', 'explicit', 'pending', 'upgrade']) {
      if (transport === 'fetch' && mode === 'upgrade') continue
      received = Promise.withResolvers()
      release = undefined
      const dispatcher = new ProxyAgent({ uri: proxyUrl, requestTls: { ca: cert } })
      // Use Undici's global dispatcher compatibility adapter for Node's bundled fetch.
      setGlobalDispatcher({
        dispatch(options, handler) {
          return (String(options.origin) === origin ? dispatcher : direct).dispatch(options, handler)
        },
      })
      const agent = new https.Agent({ ca: cert, proxyEnv: { HTTPS_PROXY: proxyUrl } })
      const send = method => transport === 'fetch' ? fetch(origin, { method }).then(answer => answer.status) :
        new Promise((resolve, reject) => {
          https.request(origin, { method, agent }, answer => answer.resume().on('end', () => resolve(answer.statusCode)))
            .on('error', reject).end()
        })
      const before = tunnels.length
      let pending
      try {
        const answer = await call(async () => {
          if (mode === 'upgrade') {
            const request = https.get(origin, { agent, headers: { connection: 'Upgrade', upgrade: 'fixture' } })
            const [reply, socket] = await once(request, 'upgrade')
            socket.destroy()
            assert.equal(reply.statusCode, 101)
          } else if (mode === 'pending') {
            pending = send('POST')
            await received.promise
          } else {
            assert.equal(await send('GET'), 204)
          }
          if (mode === 'explicit') {
            throw new FunctionProblem(422, 'application.refused', 'Fixture refusal', { outcomeUnknown: false })
          }
          return new Response(null, { status: 422 })
        })
        assert.deepEqual(tunnels.slice(before), [target], transport + ' ' + mode)
        results.push([transport, mode, answer.status, answer.headers.get('registry-function-outcome')])
        if (mode === 'explicit') results.at(-1).push((await answer.json()).outcomeUnknown)
      } finally {
        release?.()
        if (pending) assert.equal(await pending, 204)
        agent.destroy()
        await dispatcher.destroy()
      }
    }
  }
  const dispatcher = new ProxyAgent({ uri: proxyUrl, requestTls: { ca: cert } })
  try {
    const answer = await call(async () => {
      const { socket } = await upgrade(origin, { protocol: 'fixture', dispatcher })
      socket.destroy()
      return new Response(null, { status: 422 })
    })
    results.push(['undici', 'upgrade', answer.status, answer.headers.get('registry-function-outcome')])
  } finally {
    await dispatcher.destroy()
  }
  const before = tunnels.length
  const manual = await call(async () => {
    const outgoing = request(proxyUrl, { method: 'CONNECT', path: target, agent: false })
    const connected = once(outgoing, 'connect')
    outgoing.end()
    const [reply, socket] = await connected
    socket.destroy()
    assert.equal(reply.statusCode, 200)
    return new Response(null, { status: 422 })
  })
  assert.deepEqual(tunnels.slice(before), [target])
  results.push(['http', 'connect', manual.status, manual.headers.get('registry-function-outcome')])
  assert.deepEqual(methods, ['GET', 'GET', 'POST', 'GET', 'GET', 'POST'])
  assert.deepEqual(results, [
    ['fetch', 'plain', 422, null],
    ['fetch', 'explicit', 422, 'not-written', false],
    ['fetch', 'pending', 422, 'unknown'],
    ['https', 'plain', 422, null],
    ['https', 'explicit', 422, 'not-written', false],
    ['https', 'pending', 422, 'unknown'],
    ['https', 'upgrade', 422, 'unknown'],
    ['undici', 'upgrade', 422, 'unknown'],
    ['http', 'connect', 422, null],
  ])
} finally {
  setGlobalDispatcher(direct)
  await direct.destroy()
  for (const socket of tunnelSockets) socket.destroy()
  await Promise.all([peer, proxy, releaseHost].map(server => new Promise(resolve => server.close(resolve))))
}
`, compile(), ...loopbackTls(t))
})

test('native HTTP and HTTPS observe marked and definitive replies at headers', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { channel } from 'node:diagnostics_channel'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import * as http from 'node:http'
import * as https from 'node:https'
import { pathToFileURL } from 'node:url'
const key = readFileSync(process.argv[3])
const cert = readFileSync(process.argv[4])
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
for (const [transport, protocol, tls] of [[http, 'http', {}], [https, 'https', { key, cert }]]) {
  let release
  const serve = (incoming, response) => {
    if (incoming.url === '/closed') {
      incoming.socket.destroy()
      return
    }
    const marked = incoming.url === '/marked'
    response.writeEarlyHints({ link: '</fixture>; rel=preload' })
    response.writeHead(429, marked ? { 'registry-function-outcome': 'other, UnKnOwN' } : {})
    release = () => response.end('tail')
    response.write('head')
  }
  const peer = protocol === 'http' ? transport.createServer(serve) : transport.createServer(tls, serve)
  await once(peer.listen(0, '127.0.0.1'), 'listening')
  const origin = protocol + '://127.0.0.1:' + peer.address().port
  try {
    for (const [path, method, mode, marker] of [
      ...['discarded', 'destroyed', 'undrained', 'drained'].map(mode => ['/marked', 'GET', mode, 'unknown']),
      ['/known', 'POST', 'undrained', 'not-written'],
      ['/closed', 'GET', 'discarded', null],
    ]) {
      let outgoing, response, closed, ended
      const headers = Promise.withResolvers()
      const observe = ({ request, response }) => {
        if (request === outgoing) headers.resolve(response)
      }
      const diagnostics = channel('http.client.response.finish')
      diagnostics.subscribe(observe)
      release = undefined
      try {
        const handler = defineFunction('renew', async () => {
          outgoing = transport.request(origin + path, { method, ca: cert, agent: false })
          outgoing.on('error', error => {
            if (path === '/closed') assert.equal(error.code, 'ECONNRESET')
            else headers.reject(error)
          })
          closed = new Promise(resolve => outgoing.once('close', resolve))
          if (mode !== 'discarded') outgoing.on('response', answer => {
            response = answer
            if (mode === 'destroyed') answer.destroy()
            if (mode === 'drained') ended = once(answer.resume(), 'end')
          })
          outgoing.end()
          if (path === '/closed') await closed
          else {
            const answer = await headers.promise
            assert.equal(answer.statusCode, 429)
            assert.equal(answer.complete, false)
            if (mode === 'drained') {
              release()
              await ended
            }
            if (mode === 'discarded') assert.equal(outgoing.listenerCount('response'), 0)
          }
          if (method === 'POST') throw new FunctionProblem(422, 'application.refused', 'Fixture refusal', { outcomeUnknown: false })
          return new Response(null, { status: 422 })
        })
        const answer = await handler.handle(new Request(origin + '/api/functions/renew', {
          headers: platformHeaders(),
        }), hostCall())
        assert.equal(answer.status, 422)
        assert.equal(answer.headers.get('registry-function-outcome'), marker, protocol + ' ' + path + ' ' + mode)
        if (method === 'POST') assert.equal((await answer.json()).outcomeUnknown, false)
      } finally {
        diagnostics.unsubscribe(observe)
        release?.()
        response?.resume()
        await closed
      }
    }
  } finally {
    await new Promise(resolve => peer.close(resolve))
  }
}
`, compile(), ...loopbackTls(t))
})

test('direct Undici and native HTTP track pending writes and definitive 429 replies', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import { pathToFileURL } from 'node:url'
import { Pool } from 'undici'
let received, release
const peer = createServer((incoming, response) => {
  if (incoming.method !== 'POST') return response.writeHead(204).end()
  release = () => response.writeHead(429).end()
  received.resolve()
})
await once(peer.listen(0, '127.0.0.1'), 'listening')
const origin = 'http://127.0.0.1:' + peer.address().port
const pool = new Pool(origin)
const { defineFunction, FunctionProblem } = await import(new URL('server.js', pathToFileURL(process.argv[2] + '/')))
const clients = [
  async () => {
    const { statusCode, body } = await pool.request({ path: '/', method: 'POST' })
    await body.dump()
    return statusCode
  },
  () => new Promise((resolve, reject) => {
    request(origin, { method: 'POST' }, response => response.resume().on('end', () => resolve(response.statusCode)))
      .on('error', reject).end()
  }),
]
try {
  for (const send of clients) {
    for (const [mode, expected] of [
      ['plain', [422, 'unknown']], ['explicit', [422, 'unknown']], ['limited', [503, 'unknown']],
      ['answered', [422, 'not-written']],
    ]) {
      received = Promise.withResolvers()
      release = undefined
      let pending
      try {
        const handler = defineFunction('renew', async () => {
          pending = send()
          await received.promise
          if (mode === 'answered') {
            release()
            assert.equal(await pending, 429)
          }
          if (mode === 'explicit' || mode === 'answered') {
            throw new FunctionProblem(422, 'application.refused', 'Fixture refusal', { outcomeUnknown: false })
          }
          return new Response(null, { status: mode === 'limited' ? 429 : 422 })
        })
        const answer = await handler.handle(new Request(origin + '/api/functions/renew', {
          headers: platformHeaders(),
        }), hostCall({ productsUrl: new URL(origin).host }))
        assert.deepEqual([answer.status, answer.headers.get('registry-function-outcome')], expected, mode)
        if (mode !== 'plain') assert.equal((await answer.json()).outcomeUnknown, mode !== 'answered')
      } finally {
        if (mode !== 'answered') release?.()
        await pending
      }
    }
  }
} finally {
  await pool.destroy()
  await new Promise(resolve => peer.close(resolve))
}
`, compile())
})

test('native 101 handoffs with late or raw headers hold the page retry key', t => {
  const { generate, compile } = previewProject(t)
  assert.equal(generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew').status, 0)
  runScript(callFixtures + String.raw`
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import { pathToFileURL } from 'node:url'
const root = pathToFileURL(process.argv[2] + '/')
const { defineFunction, FunctionProblem } = await import(new URL('server.js', root))
const { createFunctionInvoker } = await import(new URL('../node_modules/@registrystack/client/dist/core.js', root))
const peer = createServer((_incoming, response) => response.writeHead(204).end())
const seen = []
peer.on('upgrade', (incoming, socket) => {
  seen.push(incoming.headers.upgrade)
  socket.end('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: fixture\r\n\r\n')
})
await once(peer.listen(0, '127.0.0.1'), 'listening')
const productsUrl = '127.0.0.1:' + peer.address().port
const origin = 'http://' + productsUrl
globalThis.location = { origin }
try {
  const results = []
  for (const [headers, status] of [['ordinary', 429], ['late', 429], ['raw', 429], ['late', 502], ['raw', 502]]) {
    const raw = ['Host', productsUrl, 'Connection', 'Upgrade', 'Upgrade', 'fixture']
    const handler = defineFunction('renew', async () => {
      if (headers !== 'ordinary') {
        const outgoing = request(origin, headers === 'raw' ? { headers: raw } : {})
        if (headers === 'late') {
          outgoing.setHeader('Connection', 'Upgrade')
          outgoing.setHeader('Upgrade', 'fixture')
        }
        const upgraded = once(outgoing, 'upgrade')
        const closed = once(outgoing, 'close')
        outgoing.end()
        const [response, socket] = await upgraded
        socket.destroy()
        assert.equal(response.statusCode, 101)
        await closed
      }
      if (status === 429) return new Response(null, { status })
      throw new FunctionProblem(status, 'application.refused', 'Fixture refusal', {
        type: 'https://app.example/problems/refused', outcomeUnknown: false,
      })
    })
    let marker
    const keys = []
    const attempt = createFunctionInvoker({ renew: '/api/functions/renew' }, {
      fetch: async (url, init) => {
        const sent = new Headers(init.headers)
        keys.push(sent.get('idempotency-key'))
        if (keys.length > 1) return new Response(null, { status: 204 })
        const answer = await handler.handle(new Request(url, { ...init,
          headers: platformHeaders(Object.fromEntries(sent)),
        }), hostCall({ productsUrl }))
        marker = answer.headers.get('registry-function-outcome')
        return answer
      },
    }).attempt('renew')
    const answer = await attempt({ body: { value: 'original' } })
    const changed = await attempt({ body: { value: 'changed' } }).then(result => result.status, error => error.name)
    if (changed === 'UnresolvedFunctionAttemptError') {
      assert.equal((await attempt({ body: { value: 'original' } })).status, 204)
    }
    assert.ok(keys.every(Boolean))
    results.push([headers, answer.status, marker, answer.outcomeUnknown, changed, keys[0] === keys[1]])
  }
  assert.deepEqual(seen, ['fixture', 'fixture', 'fixture', 'fixture'])
  assert.deepEqual(results, [
    ['ordinary', 429, null, false, 204, false],
    ['late', 503, 'unknown', true, 'UnresolvedFunctionAttemptError', true],
    ['raw', 503, 'unknown', true, 'UnresolvedFunctionAttemptError', true],
    ['late', 502, 'unknown', true, 'UnresolvedFunctionAttemptError', true],
    ['raw', 502, 'unknown', true, 'UnresolvedFunctionAttemptError', true],
  ])
} finally {
  await new Promise(resolve => peer.close(resolve))
}
`, compile())
})
