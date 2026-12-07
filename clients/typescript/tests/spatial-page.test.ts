import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { Transport } from '../core.ts'
import { generate } from '../generate.ts'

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
  const directory = mkdtempSync(join(tmpdir(), 'registry-spatial-page-'))
  const file = join(directory, 'client.ts')
  const packageFile = join(directory, 'package.json')
  writeFileSync(packageFile, '{"type":"module"}')
  t.after(() => {
    unlinkSync(file)
    unlinkSync(packageFile)
    rmdirSync(directory)
  })
  writeFileSync(file, generate(JSON.stringify(document), {
    breg: true,
    coreImport: fileURLToPath(new URL('../core.ts', import.meta.url)),
    schemaImport: fileURLToPath(new URL('../schema.ts', import.meta.url)),
  }))
  const program = ts.createProgram([file], {
    noEmit: true, allowImportingTsExtensions: true, strict: true, skipLibCheck: true,
    module: ts.ModuleKind.NodeNext, target: ts.ScriptTarget.ES2023,
    lib: ['lib.es2023.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
  })
  assert.deepEqual(ts.getPreEmitDiagnostics(program).filter(issue => issue.file?.fileName === file)
    .map(issue => ts.flattenDiagnosticMessageText(issue.messageText, ' ')), [])

  const { Client } = await import(file)
  const accept: string[] = []
  const geo = { type: 'FeatureCollection', features: [] }
  const client = new Client(new Transport({
    baseUrl: 'https://registry.example', token: () => 'test-actor',
    fetch: async (_url, init) => {
      const media = new Headers(init?.headers).get('accept') ?? ''
      accept.push(media)
      if (media === 'application/geo+json') {
        return Response.json(geo, { headers: { 'content-type': 'application/geo+json' } })
      }
      return Response.json({ items: ['Marindi'], pageInfo: { nextCursor: null } })
    },
  }))
  assert.deepEqual(await client.listSitesPage(), { items: ['Marindi'], nextCursor: null })
  assert.deepEqual((await client.call('listSites', { accept: 'application/geo+json' })).data, geo)
  assert.deepEqual(accept, ['application/json', 'application/geo+json'])
})
