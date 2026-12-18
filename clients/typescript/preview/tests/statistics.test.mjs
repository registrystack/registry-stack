import { strict as assert } from 'node:assert'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { createCallPasses, startCallListener } from '../call-pass.mjs'
import { compileRoutes, startPreviewGateway } from '../gateway.mjs'

const mebibyte = 1024 * 1024
const smallDocument = 512

// Bytes that differ along the whole answer, so a truncated or reordered
// relay cannot compare equal.
function statisticalDocument(size) {
  const bytes = Buffer.alloc(size)
  for (let index = 0; index < size; index++) bytes[index] = (index * 31 + (index >> 12)) & 0xff
  return bytes
}

test('preview routes admit one custom method on the last segment and BReg period and version placeholders', () => {
  const allows = compileRoutes({
    get: [
      '/v1/statistics/births:live',
      '/v1/statistics/births/releases:series',
      '/v1/statistics/births/releases/{period}',
      '/v1/statistics/births/releases/{period}/versions/{version}',
    ],
  })
  assert.equal(allows('GET', '/v1/statistics/births:live'), true)
  assert.equal(allows('GET', '/v1/statistics/births:exact'), false)
  assert.equal(allows('GET', '/v1/statistics/deaths:live'), false)
  assert.equal(allows('POST', '/v1/statistics/births:live'), false)
  assert.equal(allows('GET', '/v1/statistics/births/releases:series'), true)
  assert.equal(allows('GET', '/v1/statistics/births/releases'), false)
  for (const period of ['0001', '2026', '2026-Q1', '2026-Q4', '2026-03', '2024-02-29', '2026-12-31', '9999-Q3', '9999-11', '9999-12-30']) {
    assert.equal(allows('GET', '/v1/statistics/births/releases/' + period), true, period)
    assert.equal(allows('GET', '/v1/statistics/births/releases/' + period + '/versions/1'), true, period)
  }
  for (const period of ['0000', '9999', '9999-Q4', '9999-12', '9999-12-31', '2026-Q0', '2026-Q5', '2026-q1', '2026-00', '2026-13',
    '2026-3', '2026-02-29', '1900-02-29', '2026-04-31', '2026-W01', '26', '+2026', '2026-1-01', '{period}', '%32026']) {
    assert.equal(allows('GET', '/v1/statistics/births/releases/' + period), false, period)
  }
  assert.equal(allows('GET', '/v1/statistics/births/releases/2026/versions/9223372036854775807'), true)
  for (const version of ['0', '01', '-1', '9223372036854775808', '{version}']) {
    assert.equal(allows('GET', '/v1/statistics/births/releases/2026/versions/' + version), false, version)
  }
  const refused = [
    '/v1/statistics/births:live/releases',
    '/v1/statistics/births:live:exact',
    '/v1/statistics/:live',
    '/v1/statistics/births:',
    '/v1/statistics/births:Live',
    '/v1/statistics/births:1live',
    '/v1/statistics/births:live_cell',
    '/v1/statistics/births:' + 'a'.repeat(33),
    '/v1/statistics/{recordId}:live',
    '/v1/statistics/births/releases/{period}:series',
    '/v1/statistics/births/releases/{period}/{period}',
    '/v1/statistics/births/versions/{version}/{version}',
    '/v1/statistics/births/releases/{dataset}',
  ]
  for (const path of refused) assert.throws(() => compileRoutes({ get: [path] }), /preview route/u, path)
  assert.doesNotThrow(() => compileRoutes({ get: ['/v1/statistics/births:' + 'a'.repeat(32)] }))
})

// A Session double for the signed-in actor whose call this is: it swaps in
// the actor's own credential and names the actor's pinned BReg profile.
function signedIn(actor, profile) {
  return {
    async check() { return { kind: 'allow', headers: new Headers({ authorization: 'Bearer ' + actor + '.breg' }) } },
    accessActor: () => ({ actor, profile }),
    actor: async () => ({ kind: 'actor', actor }),
    release: async () => true,
    extendStreamPass() {},
  }
}

async function listen(t, handler) {
  const server = createServer(handler)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => {
    server.closeAllConnections()
    server.close(resolve)
  }))
  return 'http://127.0.0.1:' + server.address().port
}

// BReg's integrity header on a statistics document, which the page receives as BReg sent it.
const reprDigest = body => 'sha-256=:' + createHash('sha256').update(body).digest('base64') + ':'

// A BReg double answering the statistics reads the preview relays with the
// headers BReg's statistics answers carry (`bytes_response` in
// crates/registry-breg/src/api/statistics.rs). The gateway relays the body
// unread, so the double sends opaque bytes rather than imitate BReg's
// document. Each test builds the documents it serves, by path, before the
// double starts: a path it did not build gets a small document.
async function statisticsBreg(t, documents = new Map()) {
  const seen = []
  const small = statisticalDocument(smallDocument)
  const origin = await listen(t, (request, response) => {
    const url = new URL(request.url, 'http://127.0.0.1')
    seen.push([url.pathname, url.searchParams.get('accessProfile'), request.headers.authorization])
    const body = documents.get(url.pathname) ?? small
    response.writeHead(200, {
      'content-type': 'application/json', 'cache-control': 'no-store', vary: 'authorization, accept',
      'repr-digest': reprDigest(body), 'content-length': String(body.length),
    }).end(body)
  })
  return { origin, seen }
}

const preview = {
  page: '/', functions: [],
  actors: {
    analyst: { breg: { get: ['/v1/statistics/births:live'] } },
    reader: { breg: { get: ['/v1/statistics/births/releases/{period}', '/v1/statistics/births/releases/{period}/versions/{version}'] } },
  },
}

async function gatewayFor(t, actor, profile, breg) {
  const publicDirectory = await mkdtemp(join(tmpdir(), 'registry-preview-statistics-'))
  t.after(() => rm(publicDirectory, { recursive: true }))
  await writeFile(join(publicDirectory, 'index.html'), '<p>Statistics</p>')
  const gateway = await startPreviewGateway({
    origin: null, port: 0, application: 'http://127.0.0.1:1', publicDirectory, productId: 'births-register',
    session: signedIn(actor, profile),
    sessionProducts: { 'births-register': { origin: breg.origin, kind: 'breg' } },
    preview,
  })
  t.after(() => gateway.close())
  const read = path => fetch(gateway.origin + '/registry/births-register' + path, {
    headers: { origin: gateway.origin, 'registry-client': 'page' },
  })
  return read
}

test('a page reads live statistics and a release through the preview gateway under the actor pinned profile', async t => {
  const breg = await statisticsBreg(t)
  const analyst = await gatewayFor(t, 'analyst', 'statistics-analyst', breg)
  const live = await analyst('/v1/statistics/births:live')
  assert.equal(live.status, 200)
  assert.equal(live.headers.get('repr-digest'), reprDigest(statisticalDocument(smallDocument)))
  assert.ok(statisticalDocument(smallDocument).equals(Buffer.from(await live.arrayBuffer())))
  // The release routes belong to another actor.
  const notDeclared = await analyst('/v1/statistics/births/releases/2026-Q1')
  assert.equal(notDeclared.status, 404)
  await notDeclared.text()
  const substituted = await analyst('/v1/statistics/births:live?accessProfile=release-reader')
  assert.equal(substituted.status, 403)
  await substituted.text()

  const reader = await gatewayFor(t, 'reader', 'release-reader', breg)
  const release = await reader('/v1/statistics/births/releases/2026-Q1')
  assert.equal(release.status, 200)
  assert.ok(statisticalDocument(smallDocument).equals(Buffer.from(await release.arrayBuffer())))
  const version = await reader('/v1/statistics/births/releases/2026-03/versions/2')
  assert.equal(version.status, 200)
  await version.text()
  for (const undeclared of ['/v1/statistics/births:live', '/v1/statistics/births:exact', '/v1/statistics/births/releases',
    '/v1/statistics/births/releases/2026-Q5', '/v1/statistics/births/releases/2026-Q1/versions/0', '/v1/statistics/deaths/releases/2026']) {
    const answer = await reader(undeclared)
    assert.equal(answer.status, 404, undeclared)
    await answer.text()
  }
  assert.deepEqual(breg.seen, [
    ['/v1/statistics/births:live', 'statistics-analyst', 'Bearer analyst.breg'],
    ['/v1/statistics/births/releases/2026-Q1', 'release-reader', 'Bearer reader.breg'],
    ['/v1/statistics/births/releases/2026-03/versions/2', 'release-reader', 'Bearer reader.breg'],
  ])
})

test('a page reads a statistics answer up to BReg 8 MiB document cap and the gateway refuses a larger one', async t => {
  const version = number => '/v1/statistics/births/releases/2026-Q1/versions/' + number
  const documents = new Map([
    [version(1), statisticalDocument(5 * mebibyte)],
    [version(2), statisticalDocument(8 * mebibyte)],
    [version(3), statisticalDocument(8 * mebibyte + 1)],
  ])
  const breg = await statisticsBreg(t, documents)
  const reader = await gatewayFor(t, 'reader', 'release-reader', breg)
  for (const number of [1, 2]) {
    const answer = await reader(version(number))
    assert.equal(answer.status, 200)
    assert.ok(documents.get(version(number)).equals(Buffer.from(await answer.arrayBuffer())), String(number))
  }
  const errors = t.mock.method(console, 'error', () => {})
  const over = await reader(version(3))
  assert.equal(over.status, 502)
  assert.deepEqual(await over.json(), { message: 'Preview service unavailable' })
  assert.deepEqual(errors.mock.calls.map(call => call.arguments), [['The preview could not complete a request.']])
})

// A pass Session minted is checked by Session itself, on any product path:
// crates/registry-session/tests/functions.rs
// a_pass_expiring_during_audit_withholds_the_product_credential refuses it as
// `session.call-ended`. A public function cannot read statistics because its
// role is refused before the run starts: `check_breg_profiles`, which
// rstack dev applies to each public function's role, refuses a BReg profile
// that reaches a statistical dataset (crates/registry-platform-config/tests/
// public_function_access.rs
// refuses_record_caps_and_other_surfaces_reached_by_the_same_token).
//
// A statistics read through the run's internal listener uses the call's pass:
// once the call's deadline passes, the listener refuses the pass as ended and
// BReg never sees the read.
test('a statistics read with an expired call pass is refused as ended and never reaches BReg', async t => {
  const forwarded = []
  const passes = createCallPasses()
  const listener = await startCallListener({ passes, log() {} })
  t.after(() => listener.close())
  const declarationDigest = 'd'.repeat(64)
  const mint = deadline => passes.mint({
    owner: 'statistics-publisher', functionName: 'publish', callId: 'a'.repeat(32), products: [],
    serviceProducts: ['births-register'], declarationDigest, deadline,
    forward: async (_request, response, product, path) => {
      forwarded.push([product, path])
      response.writeHead(200, { 'content-type': 'application/json' }).end('{}')
    },
  })
  const read = pass => fetch(listener.origin + '/products/births-register/v1/statistics/births/releases/2026-Q1', {
    headers: { authorization: 'Bearer ' + pass, 'registry-function-authority': 'service',
      'registry-declaration-digest': declarationDigest },
  })
  const live = await read(mint(performance.now() + 10_000))
  assert.equal(live.status, 200)
  await live.text()
  const expired = await read(mint(performance.now() - 1))
  assert.deepEqual([expired.status, expired.headers.get('registry-session-answer'), (await expired.json()).code],
    [403, '1', 'session.call-ended'])
  assert.deepEqual(forwarded, [['births-register', '/v1/statistics/births/releases/2026-Q1']])
})

