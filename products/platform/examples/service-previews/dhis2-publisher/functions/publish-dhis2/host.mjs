// Builds this example's function with the installed client package's preview
// build, as rstack dev builds it, and runs the built module the way rstack dev's
// function host does: each call carries a call pass, and the generated
// ctx.asService.births client reaches a BReg statistics double only through the
// pass door, under the publisher role's own credential and access profile.
// A stand-in bregctl supplies the statistics contract BReg publishes for the
// dataset, as deploy/examples/business-registration/tests/statistics-bundle.mjs does.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { chmod, cp, readFile, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { memoryStore } from '@registrystack/client/functions/testing'
import { configure } from '../../configure.mjs'
import { parse } from 'yaml'
import { definitionDigest, latestFinal, releaseDefinitions, releaseDocument, releaseHeader, releasePage } from './doubles.mjs'

const example = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
const clientPackage = dirname(dirname(fileURLToPath(import.meta.resolve('@registrystack/client/core'))))
export const role = 'dhis2-publisher'
const exactRole = 'dhis2-exact'
export const profile = 'births-release-reader'
export const credential = 'Bearer service.' + role

// The statistics reads BReg publishes for the births dataset, trimmed to the
// members the publisher reads.
function statisticsContract(exact) {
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
    release: { type: 'object' }, disclosure: { type: 'object' }, exact: { type: 'object' },
  } }
  const accessProfile = { in: 'query', name: 'accessProfile', required: false, schema: { type: 'string', maxLength: 128 } }
  const definition = { in: 'query', name: 'definitionDigest', required: false, schema: sha }
  const operation = (name, parameters, responses) => ({ get: {
    operationId: 'statistics.births.' + name, parameters: [accessProfile, ...parameters], responses,
    'x-registry-statisticalDataset': 'births', 'x-registry-statisticalOperation': name,
  } })
  return {
    openapi: '3.1.0', info: { title: 'birth-register', version: '0.1.0' }, components: { schemas: {}, parameters: {} },
    paths: {
      ...(exact && { '/v1/statistics/births:exact': operation('read-exact', ['from', 'to'].map(name =>
        ({ in: 'query', name, required: true, schema: { type: 'string' } })),
      { 200: { description: 'Exact counts', content: { 'application/json': { schema: document } } }, ...refusals }) }),
      '/v1/statistics/births/releases:definitions': operation('list-release-definitions', [],
        { 200: { description: 'Release definitions', content: { 'application/json': { schema: {
          type: 'object', required: ['definitions'], properties: {
            definitions: { type: 'array', maxItems: 100, items: { type: 'object', required: ['definitionDigest', 'active'],
              properties: { definitionDigest: sha, active: { type: 'boolean' } } } },
          },
        } } } }, ...refusals }),
      '/v1/statistics/births/releases': operation('list-releases', [
        definition,
        { in: 'query', name: 'limit', required: false, schema: { type: 'integer', minimum: 1, maximum: 100, default: 50 } },
        { in: 'query', name: 'cursor', required: false, schema: { type: 'string' } },
      ], { 200: { description: 'Release headers', content: { 'application/json': { schema: {
        type: 'object', additionalProperties: false, required: ['items', 'pageInfo'], properties: {
          items: { type: 'array', items: header },
          pageInfo: { type: 'object', additionalProperties: false, required: ['hasMore', 'nextCursor'],
            properties: { hasMore: { type: 'boolean' }, nextCursor: { type: ['string', 'null'] } } },
        } } } } }, ...refusals }),
      '/v1/statistics/births/releases/{period}': operation('read-latest-release', [
        definition,
        { in: 'path', name: 'period', required: true, schema: { type: 'string', maxLength: 10 } },
        { in: 'query', name: 'status', required: false, schema: { type: 'string', enum: ['final'] } },
      ], { 200: { description: 'Latest released version', content: { 'application/json': { schema: document } } }, ...refusals }),
      '/v1/statistics/births/releases/{period}/versions/{version}': operation('read-release-version', [
        definition,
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
export async function buildBundle(root, mapping, mode, approval) {
  const project = join(root, 'service')
  if (mode) await configure(mode, project)
  else await cp(example, project, { recursive: true, filter: source => !/(?:^|\/)(?:node_modules|dist|fixture|registry-preview-client\.tgz)$/u.test(source) })
  if (mapping) await writeFile(join(project, 'functions', 'publish-dhis2', 'mapping.json'), JSON.stringify(mapping))
  if (approval) await writeFile(join(project, 'functions', 'publish-dhis2', 'approval.json'), JSON.stringify(approval))
  const service = await readFile(join(project, 'service.yaml'))
  const openapi = join(root, 'statistics.openapi.json')
  await writeFile(openapi, JSON.stringify(statisticsContract(mode === 'exact')))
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
  const config = parse(service.toString())
  const declaration = config.functions[name]
  const webhook = declaration.callers.webhook
  if (mode === 'exact') {
    assert.deepEqual(declaration.callers, { machine: { roles: [exactRole] } })
    assert.deepEqual(declaration.asService, { role: exactRole, products: ['births'] })
    assert.deepEqual(config.roles[exactRole].accessProfiles.breg, ['births-exact-reader'])
    const registry = parse(await readFile(join(project, 'project/registry.yaml'), 'utf8'))
    assert.equal(registry.statisticalDatasets.births.hooks, undefined)
    assert.deepEqual(registry.statisticalDatasets.births.exactReads, { accessProfile: 'statistics-officer' })
    assert.deepEqual(registry.accessProfiles['births-exact-reader'].permissions,
      { datasets: [{ dataset: 'births', operations: ['read-exact'] }] })
  }
  if (mode === 'signed') {
    assert.deepEqual(webhook, { scheme: 'standard-webhooks', secret: 'births-notice', delivery: 'inline' })
    assert.ok(!declaration.secrets.includes(webhook.secret))
    const registry = parse(await readFile(join(project, 'project/registry.yaml'), 'utf8'))
    assert.deepEqual(registry.statisticalDatasets.births.hooks,
      [{ id: 'release-notice', handler: { type: 'url', destinationId: 'births-observer' } }])
  }
  try {
    await buildPreview({
      file: join(project, 'service.yaml'),
      workspaceRoot: project,
      declarationDigest: createHash('sha256').update(service).digest('hex'),
      product: { id: 'births', member: 'births', audience: 'urn:example:birth-register', profile: null, project: join(project, 'project') },
      ui: { project: join(project, 'web'), output: join(project, 'web', 'dist') },
      functions: { [name]: join(project, 'functions', name, 'index.ts') },
      preview: { page: '/', breg: {}, functions: [], coordinatorFunctions: [name], ...(webhook && { webhookFunctions: [name] }) },
      functionProducts: { [name]: [] },
      functionServiceProducts: { [name]: declaration.asService },
      machineFunctions: [name],
      serviceId: config.service.publicService,
      store: { collections: ['receipts', 'runs'] },
      manifestFunctions: [{
        id: name, entry: `functions/${name}.mjs`, secrets: declaration.secrets, store: ['receipts', 'runs'],
        timeoutSeconds: 300, bodyBytes: declaration.limits.bodyBytes ?? 1024 * 1024, concurrency: { perCaller: 1, total: 1 },
      }],
    }, built)
  } finally {
    for (const [variable, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[variable]
      else process.env[variable] = value
    }
  }
  return { built, exact: mode === 'exact', manifest: JSON.parse(await readFile(join(built, 'manifest.json'), 'utf8')) }
}

export async function listen(handler) {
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
export async function statisticsBreg() {
  let activeDefinition = definitionDigest
  const history = new Map()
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
    if (url.pathname === base + '/releases:definitions') {
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ definitions: releaseDefinitions(history, activeDefinition) }))
      return
    }
    const selected = url.searchParams.get('definitionDigest') ?? activeDefinition
    const releases = new Map([...history].filter(([, entry]) => entry.header.definitionDigest === selected))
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
    changeDefinition() { activeDefinition = 'sha256:' + 'f'.repeat(64) },
    publish(period, version, options) {
      const scoped = { ...options, digest: activeDefinition }
      history.set(period + '/' + version, { header: releaseHeader(period, version, scoped), document: releaseDocument(period, version, scoped) })
    },
    withdraw(period, version) {
      const entry = history.get(period + '/' + version)
      entry.header = releaseHeader(period, version, { withdrawn: true, digest: entry.header.definitionDigest })
      entry.withdrawn = true
    },
  }
}

export async function publisherHost(t, breg, dhis2Origin, token, { built, manifest, exact }) {
  const serviceRole = exact ? exactRole : role
  assert.equal(manifest.functionServiceProducts['publish-dhis2'].role, serviceRole)
  const wire = await import(pathToFileURL(join(clientPackage, 'preview', 'call-pass.mjs')).href)
  const passes = wire.createCallPasses({ limit: 8 })
  const door = await wire.startCallListener({ passes, log: () => {} })
  t.after(() => door.close())
  // Session's role swap: the pass reaches only the function's service product,
  // with the publisher role's credential and its access profile.
  const forward = async (_request, response, product, path, rawQuery) => {
    assert.equal(product, 'births')
    const url = new URL(path + (rawQuery ? '?' + rawQuery : ''), breg.origin)
    url.searchParams.set('accessProfile', exact ? 'births-exact-reader' : profile)
    const upstream = await fetch(url, { headers: { authorization: 'Bearer service.' + serviceRole }, redirect: 'error' })
    response.writeHead(upstream.status, { 'content-type': upstream.headers.get('content-type') ?? 'application/json' })
    response.end(Buffer.from(await upstream.arrayBuffer()))
  }

  const store = memoryStore()
  const logs = []
  const module = { handle: (await import(pathToFileURL(join(built, 'functions', 'publish-dhis2.mjs')).href)).default.handle }
  const call = async (webhook, machineRole = serviceRole) => {
    const callId = wire.newCallId()
    const timeout = 300_000
    const pass = passes.mint({
      owner: 'publish-scheduler', functionName: 'publish-dhis2', callId, products: [], serviceProducts: ['births'],
      declarationDigest: manifest.declarationDigest, deadline: performance.now() + timeout, forward,
    })
    const caller = webhook ? { kind: 'service', via: 'webhook', role: null, clientId: 'webhook' }
      : { kind: 'service', via: 'machine', role: machineRole, clientId: 'publish-scheduler' }
    const request = new Request('http://127.0.0.1/api/functions/publish-dhis2', {
      method: 'POST', body: webhook?.body,
      headers: {
        [wire.functionCallHeaders.pass]: pass, [wire.functionCallHeaders.id]: callId,
        [wire.functionCallHeaders.timeout]: String(timeout),
        [wire.functionCallHeaders.caller]: wire.callerHeader(caller),
        traceparent: wire.callTraceparent(callId),
        ...(webhook ? { 'registry-call-key': 'webhook:' + webhook.eventId, 'registry-call-webhook-event': webhook.eventId,
          'registry-call-webhook-received-at': new Date().toISOString(), 'content-type': 'application/json' }
          : { 'idempotency-key': 'publish-' + callId }),
      },
    })
    const response = await module.handle(request, Object.freeze({
      productsUrl: new URL(door.origin).host, store,
      secrets: Object.freeze(exact ? { 'exact-base-url': dhis2Origin, 'exact-token': token }
        : { 'dhis2-base-url': dhis2Origin, 'dhis2-token': token }),
      bundleDigest: 'sha256:' + '0'.repeat(64), declarationDigest: manifest.declarationDigest, serviceId: manifest.serviceId,
      limits: Object.freeze({ timeoutSeconds: 300, bodyBytes: 1024 * 1024 }), log: line => logs.push(String(line)),
      dev: Object.freeze({ showErrors: true }),
    }))
    const body = await response.text()
    return { status: response.status, body: body ? JSON.parse(body) : null }
  }

  return { call, logs, module }
}
