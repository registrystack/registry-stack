import test, { type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { Transport } from '../core.ts'
import { generate } from '../generate.ts'

const baseUrl = 'https://registry.example'
const coreImport = fileURLToPath(new URL('../core.ts', import.meta.url))
const schemaImport = fileURLToPath(new URL('../schema.ts', import.meta.url))

function assertGeneratedTypes(file: string): void {
  const program = ts.createProgram([file], {
    noEmit: true, allowImportingTsExtensions: true, strict: true, skipLibCheck: true,
    module: ts.ModuleKind.NodeNext, target: ts.ScriptTarget.ES2023,
    lib: ['lib.es2023.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
  })
  assert.deepEqual(ts.getPreEmitDiagnostics(program).filter(issue => issue.file?.fileName === file)
    .map(issue => ts.flattenDiagnosticMessageText(issue.messageText, ' ')), [])
}

async function generatedClient(t: TestContext, prefix: string, document: object, checkTypes = false) {
  const directory = mkdtempSync(join(tmpdir(), prefix))
  const file = join(directory, 'client.ts')
  const packageFile = join(directory, 'package.json')
  writeFileSync(packageFile, '{"type":"module"}')
  t.after(() => {
    unlinkSync(file)
    unlinkSync(packageFile)
    rmdirSync(directory)
  })
  writeFileSync(file, generate(JSON.stringify(document), { breg: true, coreImport, schemaImport }))
  if (checkTypes) assertGeneratedTypes(file)
  return (await import(file)).Client
}

test('a spatial list keeps JSON paging and raw GeoJSON as distinct choices', async t => {
  const page = {
    type: 'object', required: ['items', 'pageInfo'],
    properties: {
      items: { type: 'array', items: { type: 'string' } },
      pageInfo: { type: 'object', required: ['nextCursor'], properties: {
        nextCursor: { type: ['string', 'null'] },
      } },
    },
  }
  const featureCollection = {
    type: 'object', required: ['type', 'features'],
    properties: {
      type: { type: 'string', const: 'FeatureCollection' },
      features: { type: 'array', items: { type: 'string' } },
    },
  }
  const document = {
    openapi: '3.1.0', info: { title: 'spatial-fixture' },
    paths: { '/v1/records/sites': { get: {
      operationId: 'listSites',
      parameters: [{ name: 'cursor', in: 'query', schema: { type: 'string' } }],
      responses: { 200: { content: {
        'application/geo+json': { schema: featureCollection },
        'application/json': { schema: page },
      } } },
    } } },
  }
  const Client = await generatedClient(t, 'registry-spatial-page-', document, true)
  const accept: string[] = []
  const geo = { type: 'FeatureCollection', features: [], items: [], pageInfo: { nextCursor: null } }
  let ignoreAccept = false
  const client = new Client(new Transport({
    baseUrl, token: () => 'test-actor',
    fetch: async (_url, init) => {
      const media = new Headers(init?.headers).get('accept') ?? ''
      accept.push(media)
      if (ignoreAccept || media === 'application/geo+json') {
        return Response.json(geo, { headers: { 'content-type': 'application/geo+json' } })
      }
      return Response.json({ items: ['Marindi'], pageInfo: { nextCursor: null } })
    },
  }))
  assert.deepEqual(await client.listSitesPage(), { items: ['Marindi'], nextCursor: null })
  assert.deepEqual((await client.call('listSites', { accept: 'application/geo+json' })).data, geo)
  ignoreAccept = true
  await assert.rejects(client.listSitesPage(), /Expected an application\/json page/u)
  assert.deepEqual(accept, ['application/json', 'application/geo+json', 'application/json'])
})

test('a page forces JSON when two media types share the same schema', async t => {
  const page = {
    type: 'object', required: ['items'],
    properties: {
      items: { type: 'array', items: { type: 'string' } },
      nextCursor: { type: ['string', 'null'] },
    },
  }
  const document = {
    openapi: '3.1.0', info: { title: 'same-schema-media-fixture' },
    paths: { '/v1/records/sites': { get: {
      operationId: 'listSites',
      parameters: [{ name: 'cursor', in: 'query', schema: { type: 'string' } }],
      responses: { 200: { content: {
        'application/json': { schema: page },
        'application/ld+json': { schema: page },
      } } },
    } } },
  }
  const Client = await generatedClient(t, 'registry-same-schema-page-', document)
  const accept: Array<string | null> = []
  const client = new Client(new Transport({
    baseUrl, token: () => 'test-actor',
    fetch: async (_url, init) => {
      accept.push(new Headers(init?.headers).get('accept'))
      return Response.json({ items: ['Marindi'] })
    },
  }))
  assert.deepEqual(await client.listSitesPage(), { items: ['Marindi'], nextCursor: null })
  assert.deepEqual(accept, ['application/json'])
})

test('a page rejects malformed item and cursor fields', async t => {
  const page = {
    type: 'object', required: ['items', 'pageInfo'],
    properties: {
      items: { type: 'array', items: { type: 'string' } },
      pageInfo: { type: 'object', properties: { nextCursor: { type: ['string', 'null'] } } },
    },
  }
  const document = {
    openapi: '3.1.0', info: { title: 'malformed-page-fixture' },
    paths: { '/v1/records/sites': { get: {
      operationId: 'listSites',
      parameters: [{ name: 'cursor', in: 'query', schema: { type: 'string' } }],
      responses: { 200: { content: {
        'application/json': { schema: page },
        'application/ld+json': { schema: page },
      } } },
    } } },
  }
  const Client = await generatedClient(t, 'registry-malformed-page-', document)
  const answers = [
    { items: 'Marindi', pageInfo: { nextCursor: null } },
    { items: ['Marindi'], pageInfo: { nextCursor: 3 } },
  ]
  const client = new Client({ profile: undefined, call: async () => ({
    data: answers.shift(), status: 200,
    headers: new Headers({ 'content-type': 'application/json' }), developmentPeer: false,
  }) })
  await assert.rejects(client.listSitesPage(), /Expected an application\/json page/u)
  await assert.rejects(client.listSitesPage(), /Expected an application\/json page/u)
})

test('spatial Record read and list helpers select JSON while raw calls retain GeoJSON', async t => {
  const record = {
    type: 'object', required: ['recordId', 'revisionId', 'domainData'],
    properties: {
      recordId: { type: 'string' }, revisionId: { type: 'string' },
      domainData: { type: 'object', properties: { name: { type: 'string' } } },
    },
  }
  const page = {
    type: 'object', required: ['items', 'pageInfo'],
    properties: {
      items: { type: 'array', items: record },
      pageInfo: { type: 'object', required: ['nextCursor'], properties: {
        nextCursor: { type: ['string', 'null'] },
      } },
    },
  }
  const feature = {
    type: 'object', required: ['type', 'id'],
    properties: { type: { type: 'string', const: 'Feature' }, id: { type: 'string' } },
  }
  const featureCollection = {
    type: 'object', required: ['type', 'features'],
    properties: {
      type: { type: 'string', const: 'FeatureCollection' },
      features: { type: 'array', items: feature },
    },
  }
  const queryProfile = {
    profile: 'site-reader', kind: 'list', maximumPageSize: 50, allowCount: false,
    selectableProperties: [], filterableProperties: [], sortableProperties: [], requiredFilters: [],
  }
  const document = {
    openapi: '3.1.0', info: { title: 'spatial-record-fixture' },
    paths: {
      '/v1/records/sites': { get: {
        operationId: 'records.site.list',
        'x-registry-operation': 'list', 'x-registry-queryKind': 'list',
        'x-registry-recordType': 'site', 'x-registry-queryProfile': queryProfile,
        'x-registry-responseShapes': {
          'application/json': 'RegistryRecordCollectionV1',
          'application/ld+json': 'RegistryRecordCollectionV1',
          'application/geo+json': 'BRegGeoJsonFeatureCollectionV1',
        },
        parameters: [
          { name: 'limit', in: 'query', schema: { type: 'integer' } },
          { name: 'cursor', in: 'query', schema: { type: 'string' } },
        ],
        responses: { 200: { content: {
          'application/json': { schema: page },
          'application/ld+json': { schema: page },
          'application/geo+json': { schema: featureCollection },
        } } },
      } },
      '/v1/records/sites/{record_id}': { get: {
        operationId: 'records.site.get',
        'x-registry-operation': 'get', 'x-registry-recordType': 'site',
        'x-registry-responseShapes': {
          'application/json': 'RegistryRecordSingleV1',
          'application/ld+json': 'RegistryRecordSingleV1',
          'application/geo+json': 'BRegGeoJsonFeatureV1',
        },
        parameters: [{ name: 'record_id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { 200: { content: {
          'application/json': { schema: {
            type: 'object', required: ['data'], properties: { data: record },
          } },
          'application/ld+json': { schema: {
            type: 'object', required: ['data'], properties: { data: record },
          } },
          'application/geo+json': { schema: feature },
        } } },
      } },
    },
  }
  const Client = await generatedClient(t, 'registry-spatial-record-', document, true)
  const accepts: Array<string | null> = []
  const row = { recordId: 'site-1', revisionId: '1', domainData: { name: 'Marindi' } }
  const malformedRow = { recordId: 'site-1', revisionId: 2, domainData: 'not a Record' }
  const geo = { type: 'Feature', id: 'site-1', data: malformedRow }
  const geoCollection = {
    type: 'FeatureCollection', features: [], items: [malformedRow], pageInfo: { nextCursor: 3 },
  }
  let ignoreAccept = false
  const client = new Client(new Transport({
    baseUrl, token: () => 'test-actor',
    fetch: async (url, init) => {
      const accept = new Headers(init?.headers).get('accept')
      accepts.push(accept)
      const list = new URL(String(url)).pathname === '/v1/records/sites'
      if (ignoreAccept || accept === 'application/geo+json') return Response.json(list ? geoCollection : geo,
        { headers: { 'content-type': 'application/geo+json' } })
      return list
        ? Response.json({ items: [row], pageInfo: { nextCursor: null } },
          { headers: { 'content-type': 'application/json; charset=utf-8' } })
        : Response.json({ data: row }, { headers: { 'content-type': 'application/json; charset=utf-8' } })
    },
  }))
  assert.deepEqual(await client.list('site'), {
    items: [{ id: 'site-1', revision: '1', data: { name: 'Marindi' } }], nextCursor: null,
  })
  assert.deepEqual(await client.read('site', 'site-1'), {
    id: 'site-1', revision: '1', data: { name: 'Marindi' },
  })
  assert.deepEqual((await client.call('records.site.get', {
    path: { record_id: 'site-1' }, accept: 'application/geo+json',
  })).data, geo)
  ignoreAccept = true
  const mismatches = await Promise.allSettled([client.list('site'), client.read('site', 'site-1')])
  assert.deepEqual(mismatches.map(result => result.status), ['rejected', 'rejected'])
  for (const result of mismatches) {
    if (result.status === 'rejected') assert.match(String(result.reason), /Expected an application\/json response/u)
  }
  assert.deepEqual(accepts, [
    'application/json', 'application/json', 'application/geo+json', 'application/json', 'application/json',
  ])
})
