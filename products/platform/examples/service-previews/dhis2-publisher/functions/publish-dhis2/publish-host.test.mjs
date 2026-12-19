// Builds this example's function with the installed client package's preview
// build, as rstack dev builds it, and runs the built module the way rstack dev's
// function host does: each call carries a call pass, and the generated
// ctx.asService.births client reaches a BReg statistics double only through the
// pass door, under the publisher role's own credential and access profile.
// A stand-in bregctl supplies the statistics contract BReg publishes for the
// dataset, as deploy/examples/business-registration/tests/statistics-bundle.mjs does.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { chmod, cp, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { memoryStore } from '@registrystack/client/functions/testing'
import { dhis2Double, key, latestFinal, releaseDocument, releaseHeader, releasePage, testMapping } from './doubles.mjs'

const example = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
const clientPackage = dirname(dirname(fileURLToPath(import.meta.resolve('@registrystack/client/core'))))
const role = 'dhis2-publisher'
const profile = 'births-release-reader'
const credential = 'Bearer service.' + role

// The statistics reads BReg publishes for the births dataset, trimmed to the
// members the publisher reads.
function statisticsContract() {
  const sha = { type: 'string', pattern: '^sha256:[0-9a-f]{64}$' }
  const problem = { description: 'Problem', content: { 'application/problem+json': { schema: { type: 'object' } } } }
  const refusals = { 400: problem, 401: problem, 403: problem, 404: problem, 410: problem, 503: problem }
  const header = {
    type: 'object', additionalProperties: false,
    required: ['dataset', 'period', 'version', 'status', 'definitionDigest', 'snapshot', 'computedAt', 'packageDigest'],
    properties: {
      dataset: { type: 'string' }, period: { type: 'string' }, version: { type: 'integer', minimum: 1 },
      status: { type: 'string', enum: ['provisional', 'final'] }, definitionDigest: sha, contentDigest: sha,
      snapshot: { type: ['string', 'null'] }, computedAt: { type: 'string' }, packageDigest: sha,
      withdrawal: { type: 'object', additionalProperties: false, required: ['withdrawnAt', 'reason'],
        properties: { withdrawnAt: { type: 'string' }, reason: { type: 'string' } } },
    },
  }
  const document = { type: 'object', required: ['format', 'dataset', 'periods', 'dimensions', 'tables'], properties: {
    format: { type: 'string' }, dataset: { type: 'object' }, periods: { type: 'array', items: { type: 'object' } },
    dimensions: { type: 'array', items: { type: 'object' } }, tables: { type: 'array', items: { type: 'object' } },
    release: { type: 'object' }, disclosure: { type: 'object' },
  } }
  const accessProfile = { in: 'query', name: 'accessProfile', required: false, schema: { type: 'string', maxLength: 128 } }
  const operation = (name, parameters, responses) => ({ get: {
    operationId: 'statistics.births.' + name, parameters: [accessProfile, ...parameters], responses,
    'x-registry-statisticalDataset': 'births', 'x-registry-statisticalOperation': name,
  } })
  return {
    openapi: '3.1.0', info: { title: 'birth-register', version: '0.1.0' }, components: { schemas: {}, parameters: {} },
    paths: {
      '/v1/statistics/births/releases': operation('list-releases', [
        { in: 'query', name: 'limit', required: false, schema: { type: 'integer', minimum: 1, maximum: 100, default: 50 } },
        { in: 'query', name: 'cursor', required: false, schema: { type: 'string' } },
      ], { 200: { description: 'Release headers', content: { 'application/json': { schema: {
        type: 'object', additionalProperties: false, required: ['items', 'pageInfo'], properties: {
          items: { type: 'array', items: header },
          pageInfo: { type: 'object', additionalProperties: false, required: ['hasMore', 'nextCursor'],
            properties: { hasMore: { type: 'boolean' }, nextCursor: { type: ['string', 'null'] } } },
        } } } } }, ...refusals }),
      '/v1/statistics/births/releases/{period}': operation('read-latest-release', [
        { in: 'path', name: 'period', required: true, schema: { type: 'string', maxLength: 10 } },
        { in: 'query', name: 'status', required: false, schema: { type: 'string', enum: ['final'] } },
      ], { 200: { description: 'Latest released version', content: { 'application/json': { schema: document } } }, ...refusals }),
      '/v1/statistics/births/releases/{period}/versions/{version}': operation('read-release-version', [
        { in: 'path', name: 'period', required: true, schema: { type: 'string', maxLength: 10 } },
        { in: 'path', name: 'version', required: true, schema: { type: 'integer', format: 'int64', minimum: 1 } },
      ], { 200: { description: 'Released version', content: { 'application/json': { schema: document } } }, ...refusals }),
    },
  }
}

const bregctl = `#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == --version ]]; then printf 'bregctl %s\\n' "$STATISTICS_FIXTURE_VERSION"; exit; fi
[[ "$1" == generate && "$2" == openapi && -d "$3" && "$4" == --output ]]
mkdir -p "$5/generated"
cp "$STATISTICS_FIXTURE_OPENAPI" "$5/generated/openapi.json"
`

// A copy of the example, built as rstack dev compiles its service.yaml for the
// preview build. `mapping` replaces the bundled mapping file in the copy.
async function buildBundle(root, mapping) {
  const project = join(root, 'service')
  await cp(example, project, { recursive: true, filter: source => !/(?:^|\/)(?:node_modules|dist|registry-preview-client\.tgz)$/u.test(source) })
  if (mapping) await writeFile(join(project, 'functions', 'publish-dhis2', 'mapping.json'), JSON.stringify(mapping))
  const service = await readFile(join(project, 'service.yaml'))
  const openapi = join(root, 'statistics.openapi.json')
  await writeFile(openapi, JSON.stringify(statisticsContract()))
  const compiler = join(root, 'bregctl')
  await writeFile(compiler, bregctl)
  await chmod(compiler, 0o700)
  const { version } = JSON.parse(await readFile(join(clientPackage, 'package.json'), 'utf8'))
  const environment = { RSTACK_BREGCTL_BIN: compiler, STATISTICS_FIXTURE_VERSION: version, STATISTICS_FIXTURE_OPENAPI: openapi }
  const previous = Object.fromEntries(Object.keys(environment).map(name => [name, process.env[name]]))
  Object.assign(process.env, environment)
  const { buildPreview } = await import(pathToFileURL(join(clientPackage, 'preview', 'build.mjs')).href)
  const built = join(root, 'built')
  const name = 'publish-dhis2'
  try {
    await buildPreview({
      file: join(project, 'service.yaml'),
      workspaceRoot: project,
      declarationDigest: createHash('sha256').update(service).digest('hex'),
      product: { id: 'births', member: 'births', audience: 'urn:example:birth-register', profile: null, project: join(project, 'project') },
      ui: { project: join(project, 'web'), output: join(project, 'web', 'dist') },
      functions: { [name]: join(project, 'functions', name, 'index.ts') },
      preview: { page: '/', breg: {}, functions: [], coordinatorFunctions: [name] },
      functionProducts: { [name]: [] },
      functionServiceProducts: { [name]: { role, products: ['births'] } },
      machineFunctions: [name],
      serviceId: 'births-dhis2',
      store: { collections: ['receipts', 'runs'] },
      manifestFunctions: [{
        id: name, entry: `functions/${name}.mjs`, secrets: ['dhis2-base-url', 'dhis2-token'], store: ['receipts', 'runs'],
        timeoutSeconds: 300, bodyBytes: 1024 * 1024, concurrency: { perCaller: 1, total: 1 },
      }],
    }, built)
  } finally {
    for (const [variable, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[variable]
      else process.env[variable] = value
    }
  }
  return { built, manifest: JSON.parse(await readFile(join(built, 'manifest.json'), 'utf8')) }
}

async function listen(handler) {
  const server = createServer(handler)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    origin: 'http://127.0.0.1:' + server.address().port,
    close: () => new Promise(resolve => {
      server.closeAllConnections()
      server.close(resolve)
    }),
  }
}

// BReg's statistics routes for births: each read is admitted only under the
// profile that holds read-releases and the publisher role's credential.
async function statisticsBreg() {
  const releases = new Map()
  const calls = []
  const base = '/v1/statistics/births'
  const server = await listen((request, response) => {
    const url = new URL(request.url, 'http://breg')
    calls.push([request.method, url.pathname, url.searchParams.get('accessProfile'), request.headers.authorization ?? null])
    const problem = (status, code) => response.writeHead(status, { 'content-type': 'application/problem+json' })
      .end(JSON.stringify({ type: 'https://id.registrystack.org/problems/registry-breg/' + code.replace('.', '/'), title: code, status, code }))
    if (request.method !== 'GET' || url.searchParams.get('accessProfile') !== profile || request.headers.authorization !== credential) {
      problem(403, 'profile.not-authorized')
      return
    }
    if (url.pathname === base + '/releases') {
      const page = releasePage(releases, Number(url.searchParams.get('limit') ?? 50), url.searchParams.get('cursor'))
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ items: page.items, pageInfo: { hasMore: page.nextCursor !== null, nextCursor: page.nextCursor } }))
      return
    }
    const latest = /^\/v1\/statistics\/births\/releases\/([0-9-]+)$/u.exec(url.pathname)
    if (latest) {
      const entry = url.searchParams.get('status') === 'final' ? latestFinal(releases, latest[1]) : undefined
      if (!entry) problem(404, 'resource.not-found')
      else response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(entry.document))
      return
    }
    const match = /^\/v1\/statistics\/births\/releases\/([0-9-]+)\/versions\/([0-9]+)$/u.exec(url.pathname)
    const entry = match && releases.get(match[1] + '/' + match[2])
    if (!entry) problem(404, 'resource.not-found')
    else if (entry.withdrawn) problem(410, 'statistical-dataset.version-withdrawn')
    else response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(entry.document))
  })
  return {
    ...server, calls,
    publish(period, version) {
      releases.set(period + '/' + version, { header: releaseHeader(period, version), document: releaseDocument(period, version) })
    },
    withdraw(period, version) {
      Object.assign(releases.get(period + '/' + version), { header: releaseHeader(period, version, { withdrawn: true }), withdrawn: true })
    },
  }
}

test('the built publisher reads releases through its service pass and delivers and withdraws in DHIS2', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'dhis2-publisher-host-')))
  t.after(() => rm(root, { recursive: true }))
  const { built, manifest } = await buildBundle(root)
  assert.deepEqual(manifest.functionServiceProducts, { 'publish-dhis2': { role, products: ['births'] } })
  assert.deepEqual(manifest.machineFunctions, ['publish-dhis2'])

  const breg = await statisticsBreg()
  t.after(() => breg.close())
  let dhis2Origin
  let dhis2
  const dhis2Server = await listen(async (request, response) => {
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    const answer = await dhis2.fetch(dhis2Origin + request.url, {
      method: request.method, headers: { authorization: request.headers.authorization },
      ...(chunks.length ? { body: Buffer.concat(chunks).toString() } : {}),
    })
    response.writeHead(answer.status, { 'content-type': 'application/json' }).end(await answer.text())
  })
  t.after(() => dhis2Server.close())
  dhis2Origin = dhis2Server.origin
  dhis2 = dhis2Double({ at: dhis2Origin })

  const wire = await import(pathToFileURL(join(clientPackage, 'preview', 'call-pass.mjs')).href)
  const passes = wire.createCallPasses({ limit: 8 })
  const door = await wire.startCallListener({ passes, log: () => {} })
  t.after(() => door.close())
  // Session's role swap: the pass reaches only the function's service product,
  // with the publisher role's credential and its access profile.
  const forward = async (request, response, product, path, rawQuery) => {
    assert.equal(product, 'births')
    const url = new URL(path + (rawQuery ? '?' + rawQuery : ''), breg.origin)
    url.searchParams.set('accessProfile', profile)
    const upstream = await fetch(url, { headers: { authorization: credential }, redirect: 'error' })
    response.writeHead(upstream.status, { 'content-type': upstream.headers.get('content-type') ?? 'application/json' })
    response.end(Buffer.from(await upstream.arrayBuffer()))
  }

  const store = memoryStore()
  const logs = []
  const module = { handle: (await import(pathToFileURL(join(built, 'functions', 'publish-dhis2.mjs')).href)).default.handle }
  const call = async () => {
    const callId = wire.newCallId()
    const timeout = 300_000
    const pass = passes.mint({
      owner: 'publish-scheduler', functionName: 'publish-dhis2', callId, products: [], serviceProducts: ['births'],
      declarationDigest: manifest.declarationDigest, deadline: performance.now() + timeout, forward,
    })
    const request = new Request('http://127.0.0.1/api/functions/publish-dhis2', {
      method: 'POST',
      headers: {
        [wire.functionCallHeaders.pass]: pass, [wire.functionCallHeaders.id]: callId,
        [wire.functionCallHeaders.timeout]: String(timeout),
        [wire.functionCallHeaders.caller]: wire.callerHeader({ kind: 'service', via: 'machine', role, clientId: 'publish-scheduler' }),
        traceparent: wire.callTraceparent(callId), 'idempotency-key': 'publish-' + callId,
      },
    })
    const response = await module.handle(request, Object.freeze({
      productsUrl: new URL(door.origin).host, store,
      secrets: Object.freeze({ 'dhis2-base-url': dhis2Origin, 'dhis2-token': 'synthetic-token' }),
      bundleDigest: 'sha256:' + '0'.repeat(64), declarationDigest: manifest.declarationDigest, serviceId: manifest.serviceId,
      limits: Object.freeze({ timeoutSeconds: 300, bodyBytes: 1024 * 1024 }), log: line => logs.push(String(line)),
      dev: Object.freeze({ showErrors: true }),
    }))
    return { status: response.status, body: await response.json() }
  }

  // The committed mapping pins an https recipient, so the built module refuses the
  // loopback double before any network call.
  breg.publish('2026-03', 1)
  const refused = await call()
  assert.equal(refused.status, 422)
  assert.equal(refused.body.code, 'destination-not-approved')
  assert.deepEqual(breg.calls, [])
  assert.deepEqual(dhis2.requests, [])

  // The same example built with its mapping aimed at the double and the synthetic definition.
  const aimed = await buildBundle(await realpath(await mkdtemp(join(root, 'aimed-'))), testMapping(mapping => mapping, dhis2Origin))
  module.handle = (await import(pathToFileURL(join(aimed.built, 'functions', 'publish-dhis2.mjs')).href)).default.handle

  const delivered = await call()
  assert.equal(delivered.status, 200, JSON.stringify(delivered.body))
  assert.deepEqual(delivered.body, { status: 'complete', periods: [{ period: '2026-03', version: 1, outcome: 'delivered' }] })
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '10')
  // Every BReg read went through the pass door as the release reader.
  assert.ok(breg.calls.length > 0)
  for (const [method, , accessProfile, authorization] of breg.calls) {
    assert.deepEqual([method, accessProfile, authorization], ['GET', profile, credential])
  }
  assert.deepEqual([...new Set(breg.calls.map(([, path]) => path))].sort(), [
    '/v1/statistics/births/releases', '/v1/statistics/births/releases/2026-03', '/v1/statistics/births/releases/2026-03/versions/1',
  ])

  breg.withdraw('2026-03', 1)
  const withdrawn = await call()
  assert.deepEqual(withdrawn.body, { status: 'complete', periods: [{ period: '2026-03', version: 1, outcome: 'withdrawn' }] })
  assert.equal([...dhis2.values.values()].filter(stored => !stored.deleted).length, 0)
  assert.doesNotMatch(JSON.stringify(logs), /synthetic-token/u)
})
