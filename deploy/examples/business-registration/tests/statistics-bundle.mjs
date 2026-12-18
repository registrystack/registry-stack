// A service bundle whose machine functions read BReg statistics through the generated
// ctx.asService client, a BReg double that serves synthetic statistical documents, and a
// stand-in for Session's machine check and pass door. The bundle is built with the client
// package's own preview build from BReg's list fixture contract with the statistics read
// operations BReg publishes for one dataset (the statistical artifacts module of the registry-breg crate).
// No release under BReg's cell bound reaches 5 MiB, so the double makes the large documents.
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { chmod, copyFile, cp, mkdir, mkdtemp, readFile, realpath, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { clientPackage } from './service-bundle.mjs'

export const mebibyte = 1024 * 1024
export const dataset = 'births'
// Each function reads statistics as its own service role, which holds one read grant.
export const statisticsFunctions = { 'release-summary': 'release-reader', 'exact-summary': 'exact-reader' }
const product = { id: 'births', member: 'births', audience: 'urn:example:births', profile: null }

const digestOf = text => 'sha256:' + createHash('sha256').update(text).digest('hex')
export const definitionDigest = digestOf('births definition')

// The statistics reads BReg publishes for the dataset, with its own document and release
// header schemas, trimmed to the members this fixture's documents use.
function statisticsPaths() {
  const sha = { type: 'string', pattern: '^sha256:[0-9a-f]{64}$' }
  const problem = { description: 'Problem', content: { 'application/problem+json': { schema: { type: 'object' } } } }
  const refusals = { 400: problem, 401: problem, 403: problem, 404: problem, 410: problem, 503: problem }
  const document = {
    type: 'object', additionalProperties: false, required: ['dataset', 'periods', 'dimensions', 'cells'],
    properties: {
      dataset: {
        type: 'object', additionalProperties: false,
        required: ['id', 'unit', 'periodKind', 'granularity', 'population', 'definitionDigest'],
        properties: {
          id: { type: 'string' }, unit: { type: 'string' }, periodKind: { type: 'string', enum: ['flow', 'stock'] },
          granularity: { type: 'string', enum: ['day', 'month', 'quarter', 'year'] }, population: { type: 'string' },
          definitionDigest: sha,
        },
      },
      periods: { type: 'array', items: {
        type: 'object', additionalProperties: false, required: ['code', 'start', 'end', 'referenceDate', 'ended'],
        properties: {
          code: { type: 'string' }, start: { type: 'string' }, end: { type: 'string' }, referenceDate: { type: 'string' },
          ended: { type: 'boolean' },
          version: { type: 'object', additionalProperties: false, required: ['version', 'status', 'contentDigest', 'snapshot'],
            properties: {
              version: { type: 'integer', minimum: 1 }, status: { type: 'string', enum: ['provisional', 'final'] },
              contentDigest: sha, snapshot: { type: ['string', 'null'] },
            } },
        },
      } },
      dimensions: { type: 'array', items: { type: 'object' } },
      cells: { type: 'array', items: {
        type: 'object', additionalProperties: false, required: ['period', 'dimensions', 'measure', 'value', 'status'],
        properties: {
          period: { type: 'string' }, dimensions: { type: 'object', additionalProperties: { type: 'string' } },
          measure: { type: 'string' }, value: { type: ['integer', 'null'] },
          status: { type: 'string', enum: ['exact', 'suppressed', 'rounded', 'not-applicable'] },
        },
      } },
      release: {
        type: 'object', additionalProperties: false, required: ['period', 'version', 'status', 'snapshot', 'computedAt', 'packageDigest'],
        properties: {
          period: { type: 'string' }, version: { type: 'integer', minimum: 1 }, status: { type: 'string', enum: ['provisional', 'final'] },
          snapshot: { type: ['string', 'null'] }, computedAt: { type: 'string' }, packageDigest: sha,
        },
      },
      exact: { type: 'object', additionalProperties: false, required: ['evaluatedAt', 'accessProfile'],
        properties: { evaluatedAt: { type: 'string' }, accessProfile: { type: 'string' } } },
    },
  }
  const header = {
    type: 'object', additionalProperties: false,
    required: ['dataset', 'period', 'version', 'status', 'definitionDigest', 'snapshot', 'computedAt', 'packageDigest'],
    properties: {
      dataset: { type: 'string' }, period: { type: 'string' }, version: { type: 'integer', minimum: 1 },
      status: { type: 'string', enum: ['provisional', 'final'] }, definitionDigest: sha, contentDigest: sha,
      snapshot: { type: ['string', 'null'] }, computedAt: { type: 'string' }, packageDigest: sha,
      withdrawal: { type: 'object', additionalProperties: false, required: ['withdrawnAt', 'reason'],
        properties: { withdrawnAt: { type: 'string' }, reason: { type: 'string', enum: ['computation-error', 'source-data-error', 'disclosure-risk'] } } },
    },
  }
  const page = {
    type: 'object', additionalProperties: false, required: ['items', 'pageInfo'],
    properties: {
      items: { type: 'array', items: header },
      pageInfo: { type: 'object', additionalProperties: false, required: ['hasMore', 'nextCursor'],
        properties: { hasMore: { type: 'boolean' }, nextCursor: { type: ['string', 'null'] } } },
    },
  }
  const accessProfile = { in: 'query', name: 'accessProfile', required: false, schema: { type: 'string', maxLength: 128 } }
  const period = { in: 'path', name: 'period', required: true, schema: { type: 'string', maxLength: 10 } }
  const version = { in: 'path', name: 'version', required: true, schema: { type: 'integer', format: 'int64', minimum: 1 } }
  const range = [
    { in: 'query', name: 'from', required: true, schema: { type: 'string', maxLength: 10 } },
    { in: 'query', name: 'to', required: true, schema: { type: 'string', maxLength: 10 } },
  ]
  const documentAnswer = {
    200: { description: 'Statistical dataset document returned.', content: { 'application/json': { schema: document } } },
    ...refusals,
  }
  const operation = (name, parameters, responses) => ({ get: {
    operationId: 'statistics.' + dataset + '.' + name, parameters: [accessProfile, ...parameters], responses,
    'x-registry-statisticalDataset': dataset, 'x-registry-statisticalOperation': name,
  } })
  const base = '/v1/statistics/' + dataset
  return {
    [base + ':exact']: operation('read-exact', range, { ...documentAnswer, 422: problem }),
    [base + '/releases']: operation('list-releases', [
      { in: 'query', name: 'limit', required: false, schema: { type: 'integer', minimum: 1, maximum: 100, default: 50 } },
      { in: 'query', name: 'cursor', required: false, schema: { type: 'string' } },
    ], { 200: { description: 'Release headers', content: { 'application/json': { schema: page } } }, ...refusals }),
    [base + '/releases/{period}/versions/{version}']: operation('read-release-version', [period, version], documentAnswer),
  }
}

// Both functions read the same way and differ only in the service role that reads. The
// function returns a small summary of what it read, never the document.
const summaryFunction = name => `import { defineFunction } from '../../generated/server.js'

type Version = { version: number; status: string; contentDigest: string }
type StatisticsDocument = {
  dataset: { definitionDigest: string }
  periods: { code: string; version?: Version }[]
  cells: unknown[]
  release?: { period: string; version: number; status: string }
}

async function digestOf(text: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))
  return 'sha256:' + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

// What one document read gave: the release and content identity of the document as it arrived,
// with BReg's integrity headers, or the status that refused it.
async function summary(read: () => Promise<{ data: unknown; headers: Headers }>) {
  try {
    const { data, headers } = await read()
    const document = data as StatisticsDocument
    return {
      status: 200,
      release: document.release ?? null,
      definitionDigest: document.dataset.definitionDigest,
      periods: document.periods.map(period => ({ code: period.code, contentDigest: period.version?.contentDigest ?? null })),
      cells: document.cells.length,
      digest: await digestOf(JSON.stringify(document)),
      reprDigest: headers.get('repr-digest'),
      etag: headers.get('etag'),
    }
  } catch (error) {
    const failure = error as { name?: string; status?: number; reason?: string }
    if (failure.name !== 'RegistryError') throw error
    return { status: failure.status ?? null, reason: failure.reason ?? null }
  }
}

export default defineFunction('${name}', async (request, ctx) => {
  const births = ctx.asService.births
  const query = new URL(request.url).searchParams
  const period = query.get('period') ?? ''
  switch (query.get('read')) {
    case 'pages': {
      const first = await births.statistics_births_list_releasesPage({ query: { limit: 1 } })
      const second = await births.statistics_births_list_releasesPage({ query: { limit: 1 } }, first.nextCursor ?? undefined)
      const headers = [first, second].map(page => page.items.map(item => ({
        period: item.period, version: item.version, status: item.status, definitionDigest: item.definitionDigest,
        contentDigest: item.contentDigest ?? null, withdrawn: item.withdrawal !== undefined,
      })))
      return Response.json({ pages: headers, more: second.nextCursor !== null })
    }
    case 'version':
      return Response.json(await summary(() => births.call('statistics.births.read-release-version', {
        path: { period, version: Number(query.get('version')) },
      })))
    case 'exact':
      return Response.json(await summary(() => births.call('statistics.births.read-exact', { query: { from: period, to: period } })))
    default:
      return new Response(null, { status: 400 })
  }
})
`

const bregctl = `#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == --version ]]; then printf 'bregctl %s\\n' "$STATISTICS_FIXTURE_VERSION"; exit; fi
[[ "$1" == generate && "$2" == openapi && -d "$3" && "$4" == --output ]]
mkdir -p "$5/generated"
cp "$STATISTICS_FIXTURE_OPENAPI" "$5/generated/openapi.json"
`

// The two machine functions, each declaring births as a service product under its own role,
// built and exported as one bundle as `rstack dev export-preview` exports it.
export async function statisticsBundle(scratch) {
  if (!clientPackage) throw new Error('Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.')
  const root = await realpath(await mkdtemp(join(scratch ?? tmpdir(), 'statistics-service-')))
  const project = join(root, 'service')
  for (const name of Object.keys(statisticsFunctions)) {
    await mkdir(join(project, 'functions', name), { recursive: true })
    await writeFile(join(project, 'functions', name, 'index.ts'), summaryFunction(name))
  }
  await mkdir(join(project, 'project'))
  await mkdir(join(project, 'web', 'src'), { recursive: true })
  await mkdir(join(project, 'web', 'public'))
  await writeFile(join(project, 'web', 'src', 'page.ts'), 'document.title = "Birth statistics"\n')
  await writeFile(join(project, 'web', 'public', 'index.html'), '<script src="/app.js"></script>\n')
  const service = 'apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\n'
  await writeFile(join(project, 'service.yaml'), service)

  const contract = JSON.parse(await readFile(join(clientPackage, 'tests', 'fixtures', 'breg-list.openapi.json'), 'utf8'))
  contract.paths = { ...contract.paths, ...statisticsPaths() }
  const openapi = join(root, 'statistics.openapi.json')
  await writeFile(openapi, JSON.stringify(contract))
  const compiler = join(root, 'bregctl')
  await writeFile(compiler, bregctl)
  await chmod(compiler, 0o700)
  const { version } = JSON.parse(await readFile(join(clientPackage, 'package.json'), 'utf8'))
  const environment = ['RSTACK_BREGCTL_BIN', 'STATISTICS_FIXTURE_VERSION', 'STATISTICS_FIXTURE_OPENAPI']
  const previous = environment.map(name => process.env[name])
  Object.assign(process.env, { RSTACK_BREGCTL_BIN: compiler, STATISTICS_FIXTURE_VERSION: version, STATISTICS_FIXTURE_OPENAPI: openapi })

  const { buildPreview } = await import(pathToFileURL(join(clientPackage, 'preview', 'build.mjs')).href)
  const built = join(root, 'built')
  const functions = Object.keys(statisticsFunctions)
  try {
    await buildPreview({
      file: join(project, 'service.yaml'),
      workspaceRoot: root,
      declarationDigest: createHash('sha256').update(service).digest('hex'),
      product: { ...product, project: join(project, 'project') },
      ui: { project: join(project, 'web'), output: join(project, 'web', 'dist') },
      functions: Object.fromEntries(functions.map(name => [name, join(project, 'functions', name, 'index.ts')])),
      preview: { page: '/', breg: {}, functions: [], coordinatorFunctions: functions },
      functionProducts: Object.fromEntries(functions.map(name => [name, []])),
      functionServiceProducts: Object.fromEntries(Object.entries(statisticsFunctions)
        .map(([name, role]) => [name, { role, products: [product.id] }])),
      machineFunctions: functions,
      serviceId: 'birth-statistics',
      manifestFunctions: functions.map(id => ({
        id, entry: `functions/${id}.mjs`, secrets: [], timeoutSeconds: 10, bodyBytes: 1024,
        concurrency: { perCaller: 8, total: 32 },
      })),
    }, built)
  } finally {
    environment.forEach((name, index) => {
      if (previous[index] === undefined) delete process.env[name]
      else process.env[name] = previous[index]
    })
  }

  const bundle = join(root, 'bundle')
  const manifest = JSON.parse(await readFile(join(built, 'manifest.json'), 'utf8'))
  await mkdir(join(bundle, 'functions'), { recursive: true })
  await writeFile(join(bundle, 'manifest.json'), JSON.stringify(manifest))
  for (const { entry } of manifest.functions) await copyFile(join(built, entry), join(bundle, entry))
  await mkdir(dirname(join(bundle, manifest.staticOutput)), { recursive: true })
  await cp(join(built, manifest.staticOutput), join(bundle, manifest.staticOutput), { recursive: true })
  return { bundle, manifest }
}

const timestamp = '2026-04-02T09:00:00Z'

// A release header as BReg lists it. A withdrawn version keeps its header with the withdrawal.
function releaseHeader(period, version, { withdrawn = false } = {}) {
  return {
    dataset, period, version, status: 'final', definitionDigest, snapshot: null, computedAt: timestamp,
    packageDigest: digestOf('package ' + period + ' ' + version),
    ...withdrawn
      ? { withdrawal: { withdrawnAt: timestamp, reason: 'computation-error' } }
      : { contentDigest: digestOf('content ' + period + ' ' + version) },
  }
}

// A statistical document of exactly `size` bytes of JSON, for one released period or an exact
// read, padded in the population description so the size is exact.
export function statisticalDocument(size, { period = '2026-Q1', version, exact } = {}) {
  const cells = []
  const cell = index => ({ period, dimensions: { district: 'd' + (index % 97), sex: index % 2 ? 'f' : 'm' }, measure: 'births', value: index % 1000, status: 'exact' })
  const document = {
    dataset: { id: dataset, unit: 'birth', periodKind: 'flow', granularity: 'quarter', population: '', definitionDigest },
    periods: [{
      code: period, start: '2026-01-01', end: '2026-04-01', referenceDate: '2026-03-31', ended: true,
      ...version !== undefined && { version: { version, status: 'final', contentDigest: digestOf('content ' + period + ' ' + version), snapshot: null } },
    }],
    dimensions: [],
    cells,
    ...version !== undefined && { release: {
      period, version, status: 'final', snapshot: null, computedAt: timestamp, packageDigest: digestOf('package ' + period + ' ' + version),
    } },
    ...exact && { exact: { evaluatedAt: '2026-04-02', accessProfile: exact } },
  }
  // Each cell adds its own JSON and, after the first, a comma.
  let length = Buffer.byteLength(JSON.stringify(document))
  for (;;) {
    const next = cell(cells.length)
    const added = Buffer.byteLength(JSON.stringify(next)) + (cells.length ? 1 : 0)
    if (length + added >= size) break
    cells.push(next)
    length += added
  }
  const short = size - length
  if (short < 0) throw new Error('The statistical document fixture cannot be that small.')
  document.dataset.population = 'p'.repeat(short)
  return Buffer.from(JSON.stringify(document))
}

// A BReg double for the births statistics. It admits each read only under the access profile
// that holds its grant, as BReg's statistics routes do, records each call, and answers a
// released version from the size named by the period: version 1 of 2026-Q1 is small,
// 2026-Q2 is 5 MiB, 2026-Q3 exactly 8 MiB and 2026-Q4 one byte over. Version 2 of 2026-Q1 is
// withdrawn, and any other version is missing.
export async function statisticsBreg() {
  const calls = []
  const sizes = { '2026-Q1': 4096, '2026-Q2': 5 * mebibyte, '2026-Q3': 8 * mebibyte, '2026-Q4': 8 * mebibyte + 1 }
  const documents = new Map()
  const documentFor = (period, options) => {
    const key = JSON.stringify([period, options])
    if (!documents.has(key)) documents.set(key, statisticalDocument(sizes[period], { period, ...options }))
    return documents.get(key)
  }
  const headers = [releaseHeader('2026-Q1', 1), releaseHeader('2026-Q1', 2, { withdrawn: true }), releaseHeader('2026-Q2', 1)]
  const problem = (response, status, code) => response.writeHead(status, { 'content-type': 'application/problem+json' })
    .end(JSON.stringify({ type: 'https://id.registrystack.org/problems/registry-breg/' + code.replace('.', '/'), title: code, status, code }))
  const send = (response, body) => response.writeHead(200, {
    'content-type': 'application/json', etag: '"' + createHash('sha256').update(body).digest('hex').slice(0, 16) + '"',
    'repr-digest': 'sha-256=:' + createHash('sha256').update(body).digest('base64') + ':',
  }).end(body)
  const base = '/v1/statistics/' + dataset
  const server = createServer((request, response) => {
    const url = new URL(request.url, 'http://breg')
    const profile = url.searchParams.get('accessProfile')
    calls.push([request.method, url.pathname, profile, request.headers.authorization ?? null])
    const grant = url.pathname === base + ':exact' ? 'exact-reader' : 'release-reader'
    if (request.method !== 'GET' || profile !== grant || request.headers.authorization !== 'Bearer service.' + grant) {
      problem(response, 403, 'profile.not-authorized')
      return
    }
    if (url.pathname === base + '/releases') {
      const start = Number(url.searchParams.get('cursor') ?? 0)
      const limit = Number(url.searchParams.get('limit') ?? 50)
      const items = headers.slice(start, start + limit)
      const next = start + limit < headers.length ? String(start + limit) : null
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ items, pageInfo: { hasMore: next !== null, nextCursor: next } }))
      return
    }
    const released = new RegExp('^' + base + '/releases/([0-9Q-]+)/versions/([0-9]+)$', 'u').exec(url.pathname)
    if (released) {
      const [, period, version] = released
      if (period === '2026-Q1' && version === '2') problem(response, 410, 'statistical-dataset.version-withdrawn')
      else if (version !== '1' || !Object.hasOwn(sizes, period)) problem(response, 404, 'resource.not-found')
      else send(response, documentFor(period, { version: 1 }))
      return
    }
    if (url.pathname === base + ':exact' && url.searchParams.get('from') === url.searchParams.get('to')
      && Object.hasOwn(sizes, url.searchParams.get('from'))) {
      send(response, documentFor(url.searchParams.get('from'), { exact: profile }))
      return
    }
    problem(response, 404, 'resource.not-found')
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    calls, documentFor, origin: 'http://127.0.0.1:' + server.address().port,
    close: () => new Promise(resolve => {
      server.closeAllConnections()
      server.close(resolve)
    }),
  }
}

// Session's side of a machine call on the reference host: its machine check admits the call
// for the function's service role with a pass that swaps only for the function's declared
// service products, and its pass door forwards each call with that role's own credential and
// access profile, streaming BReg's answer back as Envoy relays it. The credential and profile
// come from the roles this file declares in statisticsFunctions, never from the manifest: the
// manifest must name the same role for each function, or the call is refused before it is made.
export async function startServiceSession({ manifest, breg }) {
  const wire = await import(pathToFileURL(join(clientPackage, 'preview', 'call-pass.mjs')).href)
  const passes = wire.createCallPasses({ limit: 64 })
  const door = await wire.startCallListener({ passes, log: () => {} })
  const serviceProducts = manifest.functionServiceProducts ?? {}
  const forwarders = new Map(Object.entries(statisticsFunctions).map(([name, role]) => [name, { role, forward: forwardAs(role) }]))
  function forwardAs(role) {
    return async (request, response, _product, path, rawQuery) => {
      const url = new URL(path + (rawQuery ? '?' + rawQuery : ''), breg)
      url.searchParams.set('accessProfile', role)
      const upstream = await fetch(url, { headers: { authorization: 'Bearer service.' + role }, redirect: 'error' })
      const headers = Object.fromEntries([...upstream.headers].filter(([name]) => !['content-length', 'transfer-encoding', 'connection'].includes(name)))
      response.writeHead(upstream.status, headers)
      for await (const chunk of upstream.body ?? []) response.write(chunk)
      response.end()
    }
  }
  // The platform headers Session's machine check sets on one admitted call.
  function machineCall(name, client) {
    const declared = forwarders.get(name)
    const { role, products } = serviceProducts[name] ?? {}
    if (declared === undefined || role !== declared.role) {
      throw new Error(`The bundle names a service role for ${name} that the statistics fixture does not declare.`)
    }
    const callId = wire.newCallId()
    const timeout = 10_000
    const pass = passes.mint({
      owner: client, functionName: name, callId, products: [], serviceProducts: products,
      declarationDigest: manifest.declarationDigest, deadline: performance.now() + timeout, forward: declared.forward,
    })
    return {
      [wire.functionCallHeaders.pass]: pass, [wire.functionCallHeaders.id]: callId,
      [wire.functionCallHeaders.timeout]: String(timeout),
      [wire.functionCallHeaders.caller]: wire.callerHeader({ kind: 'service', via: 'machine', role: 'statistics-caller', clientId: client }),
      traceparent: wire.callTraceparent(callId),
    }
  }
  return { productsUrl: new URL(door.origin).host, machineCall, close: () => door.close() }
}

// A machine client's verified token, as the rstack dev gateway's machine route checks it, and
// the route's configuration: each statistics function admits the one machine client.
export function statisticsMachine(client = 'statistics-client') {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const issuer = 'https://machine-issuer.example'
  const audience = 'urn:registry:service:birth-statistics:functions'
  const now = Math.floor(Date.now() / 1000)
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const names = Object.keys(statisticsFunctions)
  const signed = encode({ alg: 'ES256', typ: 'at+jwt' }) + '.' + encode({
    iss: issuer, aud: audience, client_id: client, scope: names.map(name => 'function:' + name).join(' '),
    iat: now, exp: now + 300, registry_actor_kind: 'service',
  })
  const signature = sign('sha256', Buffer.from(signed), { key: privateKey, dsaEncoding: 'ieee-p1363' })
  return {
    config: { issuer, audience, jwk: publicKey.export({ format: 'jwk' }),
      functions: Object.fromEntries(names.map(name => [name, { [client]: { kind: 'machine', role: 'statistics-caller' } }])) },
    authorization: 'Bearer ' + signed + '.' + signature.toString('base64url'),
  }
}
