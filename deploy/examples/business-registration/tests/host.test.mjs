import assert from 'node:assert/strict'
import { mkdtemp, mkdir, writeFile, rm, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { request as httpRequest } from 'node:http'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { bundleDigest, startHost } from '../host.mjs'

// REFERENCE_HOLDER_MODULE names the client's holder-function module, such as the repository's
// clients/typescript/holder-function.ts, standing in for the generated host client's copy.
if (!process.env.REFERENCE_HOLDER_MODULE) throw new Error('Set REFERENCE_HOLDER_MODULE to the holder-function module.')
const { createHolderActionHandler } = await import(pathToFileURL(process.env.REFERENCE_HOLDER_MODULE).href)

const route = '/functions/register-business'
const attemptKey = '00000000-0000-4000-8000-000000000052'
const recordId = '00000000-0000-4000-8000-000000000001'
const submission = { legalName: ' Harbour Bicycle Cooperative ', registrationNumber: ' BR-2026-001' }

// The bundle's function: prepare trims, and records what it received. Its default export
// is the rstack dev wiring, which the reference host must never call.
const registrationModule = `
  export function prepare(value, options) {
    globalThis.referencePrepareCalls?.push({ value, keys: Object.keys(options ?? {}) })
    if (value.legalName === 'name an owner') return { ...value, owner: 'someone-else' }
    if (value.legalName === 'change on reread') {
      let reads = 0
      return {
        get legalName() { return ++reads === 1 ? 'Checked Name' : 'x'.repeat(500) },
        registrationNumber: 'BR-1',
      }
    }
    return { legalName: value.legalName.trim(), registrationNumber: value.registrationNumber.trim() }
  }
  export default () => { globalThis.referenceDefaultCalled = true; throw new Error('never call the preview wiring') }
`

async function fixture(t, module = registrationModule) {
  const root = await mkdtemp(join(tmpdir(), 'reference-host-test-'))
  t.after(() => rm(root, { recursive: true }))
  await mkdir(join(root, 'functions'))
  await mkdir(join(root, 'project/web/dist'), { recursive: true })
  const manifest = {
    product: { id: 'businesses', profile: 'business-registrar' },
    functions: ['register-business'],
    staticOutput: 'project/web/dist',
  }
  await writeFile(join(root, 'manifest.json'), JSON.stringify(manifest))
  await writeFile(join(root, 'functions/register-business.mjs'), module)
  for (const name of ['index.html', 'app.js', 'service.css']) {
    await writeFile(join(root, 'project/web/dist', name), name)
  }
  return root
}

// The generated server client, standing in for the one the recipe step generates.
function generatedClient() {
  const calls = []
  return {
    calls,
    client: {
      createHolderActionHandler,
      createRegistryServerClient({ baseUrl, token }) {
        return {
          businesses: {
            async invoke(action, input, options) {
              calls.push({ baseUrl, credential: token(), action, input, options: { ...options, signal: !!options.signal } })
              return { data: { results: { business: { recordId, revision: 1 } } } }
            },
          },
        }
      },
    },
  }
}

async function start(t, root, generated = generatedClient()) {
  const outcomes = []
  globalThis.referencePrepareCalls = []
  globalThis.referenceDefaultCalled = false
  const host = await startHost(root, await bundleDigest(root), {
    functionsPort: 0, pagesPort: 0, client: generated.client, report: outcome => outcomes.push(outcome),
  })
  t.after(host.close)
  return { host, outcomes, calls: generated.calls }
}

function post(origin, { path = route, body = submission, authorization = 'Bearer synthetic.caller.token', key = attemptKey, type = 'application/json' } = {}) {
  const headers = { 'content-type': type, 'idempotency-key': key }
  if (authorization) headers.authorization = authorization
  return fetch(origin + path, { method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body) })
}

test('the host prepares with the bundle and invokes register-business with the caller credential', async t => {
  const { host, outcomes, calls } = await start(t, await fixture(t))
  const response = await post(host.functionsOrigin)
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { recordId })
  assert.deepEqual(calls, [{
    baseUrl: 'http://127.0.0.1:8100',
    credential: 'synthetic.caller.token',
    action: 'register-business',
    input: { legalName: 'Harbour Bicycle Cooperative', registrationNumber: 'BR-2026-001' },
    options: { accessProfile: 'business-registrar', idempotencyKey: attemptKey, signal: true },
  }])
  // The function saw the projected value and a signal, never the request or the credential.
  assert.deepEqual(globalThis.referencePrepareCalls, [{ value: submission, keys: ['signal'] }])
  assert.equal(globalThis.referenceDefaultCalled, false)
  assert.deepEqual(outcomes, [{ class: 'succeeded', attemptKey, status: 200 }])
})

test('the host serves only the relayed function path', async t => {
  const { host, outcomes, calls } = await start(t, await fixture(t))
  for (const path of ['/api/functions/register-business', route + '?unexpected=true', '/functions/other', route + '/']) {
    assert.equal((await post(host.functionsOrigin, { path })).status, 404, path)
  }
  assert.equal(calls.length, 0)
  assert.equal(globalThis.referencePrepareCalls.length, 0)
  assert.deepEqual(outcomes, Array(4).fill({ class: 'request-refused', attemptKey: undefined, status: 404 }))
})

function send(origin, method, path = route) {
  return new Promise((resolve, reject) => {
    const sent = httpRequest(origin + path, { method }, response => {
      response.resume()
      response.on('end', () => resolve(response.statusCode))
    })
    sent.on('error', reject)
    sent.end()
  })
}

test('the host answers any other method with 405 and one outcome', async t => {
  const { host, outcomes, calls } = await start(t, await fixture(t))
  for (const method of ['GET', 'PUT', 'TRACE']) {
    assert.equal(await send(host.functionsOrigin, method), 405, method)
  }
  assert.equal(calls.length, 0)
  assert.equal(globalThis.referencePrepareCalls.length, 0)
  assert.deepEqual(outcomes, Array(3).fill({ class: 'request-refused', attemptKey: undefined, status: 405 }))
})

test('a body past the binding limit answers 413 with one outcome', async t => {
  const { host, outcomes, calls } = await start(t, await fixture(t))
  assert.equal((await post(host.functionsOrigin, { body: 'x'.repeat(70_000) })).status, 413)
  assert.equal(calls.length, 0)
  assert.deepEqual(outcomes, [{ class: 'request-refused', attemptKey, status: 413 }])
})

test('a failing outcome hook on the host leaves its own answer unchanged', async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const root = await fixture(t)
  const host = await startHost(root, await bundleDigest(root), {
    functionsPort: 0, pagesPort: 0, client: generatedClient().client,
    report: () => { throw new Error('synthetic hook failure') },
  })
  t.after(host.close)
  assert.equal((await post(host.functionsOrigin, { path: '/functions/other' })).status, 404)
  assert.equal(await send(host.functionsOrigin, 'TRACE'), 405)
  assert.deepEqual(logged.mock.calls.map(call => call.arguments), [
    ['The holder outcome hook failed.'], ['The holder outcome hook failed.'],
  ])
})

test('a prepared value is read once, so it cannot change after its check', async t => {
  const { host, calls } = await start(t, await fixture(t))
  const response = await post(host.functionsOrigin, { body: { ...submission, legalName: 'change on reread' } })
  assert.equal(response.status, 200)
  assert.deepEqual(calls[0].input, { legalName: 'Checked Name', registrationNumber: 'BR-1' })
})

test('the host refuses requests outside the binding before preparation', async t => {
  const { host, calls } = await start(t, await fixture(t))
  for (const [name, options, status] of [
    ['no bearer', { authorization: null }, 401],
    ['two bearers', { authorization: 'Bearer a, Bearer b' }, 401],
    ['no attempt key', { key: '' }, 400],
    ['not JSON', { type: 'text/plain' }, 400],
    ['extra member', { body: { ...submission, note: 'dropped' } }, 400],
    ['owner member', { body: { ...submission, owner: 'someone-else' } }, 400],
    ['name too long', { body: { ...submission, legalName: 'x'.repeat(161) } }, 400],
    ['blank number', { body: { ...submission, registrationNumber: '   ' } }, 400],
    ['too large', { body: 'x'.repeat(32_769) }, 413],
  ]) {
    assert.equal((await post(host.functionsOrigin, options)).status, status, name)
  }
  assert.equal(calls.length, 0)
  assert.equal(globalThis.referencePrepareCalls.length, 0)
})

test('a preparation that names an owner is refused before BReg', async t => {
  const { host, outcomes, calls } = await start(t, await fixture(t))
  const response = await post(host.functionsOrigin, { body: { ...submission, legalName: 'name an owner' } })
  assert.equal(response.status, 502)
  assert.equal(calls.length, 0)
  assert.deepEqual(outcomes, [{ class: 'preparation-refused', attemptKey, status: 502 }])
})

test('the outcome log carries no submitted value and no credential', async t => {
  const lines = []
  t.mock.method(console, 'log', line => lines.push(line))
  t.mock.method(console, 'error', line => lines.push(line))
  const root = await fixture(t)
  globalThis.referencePrepareCalls = []
  const generated = generatedClient()
  const host = await startHost(root, await bundleDigest(root), { functionsPort: 0, pagesPort: 0, client: generated.client })
  t.after(host.close)
  await post(host.functionsOrigin)
  await post(host.functionsOrigin, { authorization: null })
  assert.deepEqual(lines.map(line => JSON.parse(line)), [
    { event: 'holder-outcome', class: 'succeeded', attemptKey, status: 200 },
    { event: 'holder-outcome', class: 'unauthenticated', status: 401 },
  ])
  for (const value of ['synthetic.caller.token', 'Harbour', 'BR-2026-001', recordId]) {
    assert.ok(!lines.join('\n').includes(value), value)
  }
})

test('a bundle without prepare is refused at start', async t => {
  const root = await fixture(t, 'export default () => request => new Response(null)')
  await assert.rejects(
    startHost(root, await bundleDigest(root), { functionsPort: 0, pagesPort: 0, client: generatedClient().client }),
    /must export prepare/,
  )
})

test('the host serves only the page assets', async t => {
  const { host } = await start(t, await fixture(t))
  const page = await fetch(host.pagesOrigin)
  assert.equal((await page.text()), 'index.html')
  assert.equal(page.headers.get('content-type'), 'text/html; charset=utf-8')
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(
    page.headers.get('content-security-policy'),
    "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
  )
  assert.equal((await fetch(host.pagesOrigin + '/app.js', { method: 'HEAD' })).status, 200)
  assert.equal((await fetch(host.pagesOrigin + '/app.js', { method: 'POST' })).status, 405)
  for (const path of ['/manifest.json', '/functions/register-business.mjs', '/project/web/dist/index.html']) {
    assert.equal((await fetch(host.pagesOrigin + path)).status, 404)
  }
})

test('refuses changed bundles before importing function code', async t => {
  const root = await fixture(t)
  const expected = await bundleDigest(root)
  await writeFile(join(root, 'functions/register-business.mjs'), 'throw new Error("never import this")')
  await assert.rejects(startHost(root, expected, { client: generatedClient().client }), /bundle digest differs/)
})

test('pins the digest rstack dev export-preview prints for the same bundle', async () => {
  // crates/registry-rstack-dev/src/preview_export.rs pins the same value for this fixture.
  const fixture = fileURLToPath(new URL('./bundle', import.meta.url))
  assert.equal(await bundleDigest(fixture), '4156a7e44cde4dbb78af14ee722dffcdfd9388f7b70400bdd124ad935f44e2a4')
})

test('covers every file in the bundle, not only the files the host serves', async t => {
  const root = await fixture(t)
  const path = join(root, 'project/web/dist/extra.txt')
  const bytes = Buffer.alloc(256 * 1024 + 1, 0x61)
  await writeFile(path, bytes)
  const expected = await bundleDigest(root)
  bytes[bytes.length - 1] = 0x62
  await writeFile(path, bytes)
  assert.notEqual(await bundleDigest(root), expected)
})

test('serves the page bytes verified at startup after the file changes', async t => {
  const root = await fixture(t)
  const expected = await bundleDigest(root)
  const host = await startHost(root, expected, { functionsPort: 0, pagesPort: 0, client: generatedClient().client })
  t.after(() => host.close())
  await writeFile(join(root, 'project/web/dist/index.html'), 'replacement')
  assert.equal(await (await fetch(host.pagesOrigin)).text(), 'index.html')
})

test('refuses a bundle without a file the host serves', async t => {
  for (const missing of ['functions/register-business.mjs', 'project/web/dist/index.html']) {
    const root = await fixture(t)
    await rm(join(root, missing))
    await assert.rejects(bundleDigest(root), { code: 'ENOENT' }, missing)
  }
})

test('refuses files that resolve outside the bundle', async t => {
  const root = await fixture(t)
  const file = join(root, 'project/web/dist/app.js')
  await rm(file)
  await symlink('/etc/hosts', file)
  await assert.rejects(bundleDigest(root), /leaves the bundle/)
})
