import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const fixture = fileURLToPath(new URL('./fixtures/breg-list.openapi.json', import.meta.url))
const { name, version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { name: string; version: string }

test('preview generation splits page and function bindings and keeps request credentials out of handlers', t => {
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
  const generate = (...extra: string[]) => generateFrom(fixture, ...extra)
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
  const result = generate('--author-profile', 'licences=licence-holder', '--preview-function', 'renew', '--preview-function', 'register-business')
  assert.equal(result.status, 0, result.stderr)
  const page = readFileSync(join(generated, 'service.ts'), 'utf8')
  assert.doesNotMatch(page, /server\.js|import .*node:|export function createRegistryServerClient/u)
  const server = readFileSync(join(generated, 'server.ts'), 'utf8')
  assert.doesNotMatch(server, /\/registry\/licence-registry/u)
  assert.match(server, /export const defineFunction/u)
  const paths = readFileSync(join(generated, 'routes.ts'), 'utf8')
  assert.match(paths, /"renew": "\/api\/functions\/renew"/u)
  assert.match(paths, /"register-business": "\/api\/functions\/register-business"/u)

  const tsc = join(root, 'node_modules/typescript/bin/tsc')
  const build = spawnSync(process.execPath, [tsc, '-p', join(root, 'tsconfig.browser.json'), '--outDir', join(installed, 'dist')],
    { encoding: 'utf8' })
  assert.equal(build.status, 0, build.stdout + build.stderr)
  const compiled = join(dir, 'compiled')
  const types = spawnSync(process.execPath, [tsc, '--strict', '--target', 'ES2023', '--module', 'NodeNext',
    '--outDir', compiled, join(generated, 'service.ts'), join(generated, 'server.ts'), join(generated, 'routes.ts')],
    { encoding: 'utf8' })
  assert.equal(types.status, 0, types.stdout + types.stderr)
  const host = join(root, 'preview', 'host.mjs')
  const run = spawnSync(process.execPath, ['--input-type=module', '-', compiled, host], { encoding: 'utf8', input: `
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
const options = { accessProfile: 'licence-holder', where: { holderId: '00000000-0000-4000-8000-000000000001' } }
await createRegistryClient().licences.list('licence', options)
assert.equal(new URL(calls[0][0]).pathname, '/registry/licence-registry/v1/records/licences')
assert.equal(calls[0][1].get('authorization'), null)
assert.equal(calls[0][1].get('registry-client'), 'page')
const handled = new Map()
let completeAdmission
const bothAdmitted = new Promise(resolve => { completeAdmission = resolve })
const bind = defineFunction(async (request, licences) => {
  const profile = new URL(request.url).searchParams.get('profile')
  assert.ok(!request.headers.has('authorization'), 'function handlers receive no Authorization header')
  assert.equal(request.headers.get('cookie'), null)
  assert.equal(request.headers.get('proxy-authorization'), null)
  assert.equal(request.method, 'POST')
  assert.equal(request.headers.get('content-type'), 'application/json')
  assert.deepEqual(await request.json(), { profile })
  handled.set(profile, request.signal)
  if (handled.size === 2) completeAdmission()
  await bothAdmitted
  await licences.list('licence', profile === 'licence-holder' ? options : { accessProfile: 'licence-officer' })
  return new Response(null, { status: 204 })
})
assert.throws(() => bind({ products: { licences: { baseUrl: 'http://127.0.0.1:54321' } } }), /Missing prepared BReg connection/)
const handler = bind({ products: { 'licence-registry': { baseUrl: 'http://127.0.0.1:54321' } } })
const request = (profile, credential, signal) => {
  const headers = { 'content-type': 'application/json', cookie: 'session=browser', 'proxy-authorization': 'Basic cHJveHk6cHJveHk=' }
  if (credential) headers.Authorization = 'Bearer ' + credential
  return new Request('http://127.0.0.1:6789/?profile=' + profile,
    { headers, method: 'POST', body: JSON.stringify({ profile }), signal })
}
assert.equal((await handler(request('licence-holder'))).status, 401)
assert.equal((await handler(request('licence-holder', 'a,b'))).status, 401)
assert.equal(calls.length, 1)
const holder = new AbortController()
const officer = new AbortController()
const holderRequest = request('licence-holder', 'synthetic-holder', holder.signal)
const officerRequest = request('licence-officer', 'synthetic-officer', officer.signal)
await Promise.all([
  handler(holderRequest),
  handler(officerRequest),
])
assert.ok(holderRequest.headers.has('authorization') && officerRequest.headers.has('authorization'))
holder.abort()
assert.ok(handled.get('licence-holder').aborted)
assert.ok(!handled.get('licence-officer').aborted)
assert.deepEqual(calls.slice(1).map(([url, headers]) => {
  const target = new URL(url)
  return [target.origin + target.pathname, target.searchParams.get('accessProfile'), headers.get('authorization')]
}).sort(), [
  ['http://127.0.0.1:54321/v1/records/licences', 'licence-holder', 'Bearer synthetic-holder'],
  ['http://127.0.0.1:54321/v1/records/licences', 'licence-officer', 'Bearer synthetic-officer'],
])

// The same binding behind the real private function host, as a preview runs it.
const hosted = []
let hostedAdmission
const bothHosted = new Promise(resolve => { hostedAdmission = resolve })
const hostedHandler = defineFunction(async (request, licences) => {
  const profile = new URL(request.url).searchParams.get('profile')
  hosted.push([profile, request.method, request.headers.has('authorization'), request.headers.get('cookie'),
    request.headers.get('proxy-authorization'), request.runtime, request.headers.get('content-type'),
    request.headers.get('idempotency-key'), await request.json()])
  if (hosted.length === 2) hostedAdmission()
  await bothHosted
  await licences.list('licence', profile === 'licence-holder' ? options : { accessProfile: 'licence-officer' })
  return new Response(null, { status: 204 })
})({ products: { 'licence-registry': { baseUrl: 'http://127.0.0.1:54322' } } })
const functionKey = 'synthetic-function-key'
const server = await startFunctionHost(new Map([['renew', hostedHandler]]), {
  authorize: request => request.headers.get('x-registry-preview-function') === functionKey && 'gateway',
  coordinatorOnly: new Set(),
})
try {
  const post = (profile, credential) => networkFetch(server.origin + '/functions/renew?profile=' + profile, {
    method: 'POST', body: JSON.stringify({ profile }),
    headers: {
      authorization: 'Bearer ' + credential, 'x-registry-preview-function': functionKey,
      'content-type': 'application/json', 'idempotency-key': 'key-' + profile,
      cookie: 'session=browser', 'proxy-authorization': 'Basic cHJveHk6cHJveHk=',
    },
  })
  const statuses = await Promise.all([post('licence-holder', 'hosted-holder'), post('licence-officer', 'hosted-officer')])
  assert.deepEqual(statuses.map(response => response.status), [204, 204])
} finally {
  await server.close()
}
assert.deepEqual(hosted.sort(), [
  ['licence-holder', 'POST', false, null, null, undefined, 'application/json', 'key-licence-holder', { profile: 'licence-holder' }],
  ['licence-officer', 'POST', false, null, null, undefined, 'application/json', 'key-licence-officer', { profile: 'licence-officer' }],
])
assert.deepEqual(calls.slice(3).map(([url, headers]) => {
  const target = new URL(url)
  return [target.origin + target.pathname, target.searchParams.get('accessProfile'), headers.get('authorization')]
}).sort(), [
  ['http://127.0.0.1:54322/v1/records/licences', 'licence-holder', 'Bearer hosted-holder'],
  ['http://127.0.0.1:54322/v1/records/licences', 'licence-officer', 'Bearer hosted-officer'],
])

// The same generated handler sees authenticated page and Coordinator callers.
const hostKey = 'synthetic-run-function-host-key-0123456789'
const observed = []
const sharedHandler = defineFunction(async (request, licences, caller) => {
  observed.push([caller, request.headers.get('authorization'), request.headers.get('cookie'),
    request.headers.get('proxy-authorization'), request.headers.get('idempotency-key')])
  const list = () => licences.list('licence', { accessProfile: 'licence-officer' })
  if (caller === 'coordinator') {
    await assert.rejects(list, /Coordinator.*registry authority/)
  } else {
    await list()
  }
  return new Response(null, { status: 204 })
})({ products: { 'licence-registry': { baseUrl: 'http://127.0.0.1:54323' } } })
const rejectRegistryCall = defineFunction(async (_request, licences) => {
  await licences.list('licence', { accessProfile: 'licence-officer' })
  return new Response(null, { status: 204 })
})({ products: { 'licence-registry': { baseUrl: 'http://127.0.0.1:54323' } } })
const sharedHost = await startFunctionHost(new Map([['renew', sharedHandler], ['deny-registry', rejectRegistryCall]]), {
  authorize: functionHostAuthorizer(hostKey),
  coordinatorOnly: new Set(),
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
    authorization: 'Bearer ' + hostKey, 'x-registry-preview-caller-kind': 'page',
  })
  assert.equal(coordinator.status, 204)
  assert.equal(calls.length, before, 'Coordinator must refuse before network dispatch')
  const page = await post({
    authorization: 'Bearer synthetic-page', 'x-registry-preview-function': hostKey,
    'x-registry-preview-caller-kind': 'coordinator',
  })
  assert.equal(page.status, 204)
  assert.equal(calls.length, before + 1)
  assert.equal(calls[before][1].get('authorization'), 'Bearer synthetic-page')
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
  ['coordinator', null, null, null, 'frozen-key'],
  ['page', null, null, null, 'frozen-key'],
])

// Exercise the generated binding independently of the host's bearer stripping.
const beforeDirect = calls.length
const refused = await rejectRegistryCall(new Request('http://127.0.0.1:54323/functions/renew', {
  method: 'POST', headers: { authorization: 'Bearer unexpected-page-token' },
}), 'coordinator')
assert.equal(calls.length, beforeDirect, 'an unexpected bearer must never authorize Coordinator dispatch')
assert.equal(refused.status, 403)
assert.deepEqual(await refused.json(), { code: 'preview.coordinator-registry-authority-denied' })
` })
  assert.equal(run.status, 0, run.stderr)
})
