import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { Transport } from '../core.ts'
import { generate } from '../generate.ts'

const string = { type: 'string' }
const ref = (name: string) => ({ $ref: '#/components/schemas/' + name })
const object = (properties: Record<string, object>) => ({
  type: 'object', additionalProperties: false, required: Object.keys(properties), properties,
})
const parameter = (name: string, schema: object) => ({ in: 'path', name, required: true, schema })
const operation = (operationId: string, schema: object, parameters: object[] = []) => ({
  operationId, parameters,
  responses: { 200: { description: 'Success', content: { 'application/json': { schema } } } },
})

const batchSchema = (domainData: object) => object({
  snapshot: string,
  results: { type: 'array', items: object({
    operation: { enum: ['create', 'patch'] },
    record: object({
      recordId: { type: 'string', format: 'uuid' },
      revisionId: { type: 'string', pattern: '^[1-9][0-9]*$' },
      domainData,
    }),
    etag: string,
  }) },
})

const batchPath = '/v1/records/enrolments:batch'
const chunkPath = '/v1/records/enrolments/ingestion-runs/{run_id}/chunks'
const receiptPath = chunkPath + '/{chunk_index}/receipt'
const runIdParameter = parameter('run_id', { type: 'string', format: 'uuid' })
const source = JSON.stringify({
  openapi: '3.1.0', info: { title: 'BReg write result fixture' },
  components: { schemas: {
    Enrolment: object({ name: string }),
    Batch: batchSchema(ref('Enrolment')),
    Receipt: object({
      chunkIndex: { type: 'integer', minimum: 0 },
      digest: { type: 'string', pattern: '^[0-9a-f]{64}$' },
      replayed: { type: 'boolean' },
      erased: { const: false },
      batch: batchSchema({ type: 'object' }),
    }),
  } },
  paths: {
    [batchPath]: { post: operation('records.enrolment.batch', ref('Batch')) },
    [chunkPath]: { post: operation('enrolment.ingestion.submitChunk',
      object({ run: object({ runId: string }), receipt: ref('Receipt') }), [runIdParameter]) },
    [receiptPath]: { get: operation('enrolment.ingestion.chunkReceipt', ref('Receipt'),
      [runIdParameter, parameter('chunk_index', { type: 'integer', minimum: 0 })]) },
  },
})

test('generated Fetch output types expose the nested BReg write result in all three replies', () => {
  const entry = fileURLToPath(new URL('../generated/breg-minimal.ts', import.meta.url))
  const output = generate(source, { breg: true, coreImport: '../core.ts', schemaImport: '../schema.ts' }) + `
type Result<DomainData> = {
  operation: 'create' | 'patch'
  record: { recordId: string; revisionId: string; domainData: DomainData }
  etag: string
}
type Batch<DomainData> = { snapshot: string; results: Result<DomainData>[] }
type Receipt = { chunkIndex: number; digest: string; replayed: boolean; erased: false; batch: Batch<Record<string, JsonValue>> }
type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false
type Assert<T extends true> = T
type Direct = Assert<Equal<Operations['records.enrolment.batch']['output'], Batch<{ name: string }>>>
type Submit = Assert<Equal<Operations['enrolment.ingestion.submitChunk']['output'], { run: { runId: string }; receipt: Receipt }>>
type Read = Assert<Equal<Operations['enrolment.ingestion.chunkReceipt']['output'], Receipt>>
`
  const options: ts.CompilerOptions = {
    strict: true, noEmit: true, skipLibCheck: true, types: [],
    target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.NodeNext, allowImportingTsExtensions: true,
  }
  const host = ts.createCompilerHost(options)
  const readFile = host.readFile
  host.readFile = path => path === entry ? output : readFile(path)
  assert.equal(ts.formatDiagnostics(ts.getPreEmitDiagnostics(ts.createProgram([entry], options, host)), host), '')
})

test('generated Fetch calls preserve nested results and the declared reply envelopes', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-write-results-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'client.ts')
  writeFileSync(file, generate(source, {
    breg: true,
    coreImport: fileURLToPath(new URL('../core.ts', import.meta.url)),
    schemaImport: fileURLToPath(new URL('../schema.ts', import.meta.url)),
  }))
  const { Client } = await import(file)
  const runId = '00000000-0000-4000-8000-000000000001'
  const batch = { snapshot: 'opaque-snapshot', results: [{
    operation: 'create',
    record: {
      recordId: '00000000-0000-4000-8000-000000000002',
      revisionId: '9007199254740993',
      domainData: { name: 'Example enrolment' },
    },
    etag: '"breg-fixture"',
  }] }
  const receipt = { chunkIndex: 0, digest: 'a'.repeat(64), replayed: false, erased: false, batch }
  const submission = { run: { runId }, receipt }
  const replies = new Map<string, unknown>([
    ['POST ' + batchPath, batch],
    ['POST ' + chunkPath.replace('{run_id}', runId), submission],
    ['GET ' + receiptPath.replace('{run_id}', runId).replace('{chunk_index}', '0'), receipt],
  ])
  const client = new Client(new Transport({
    baseUrl: 'https://registry.example', token: () => 'fixture',
    fetch: async (url, init) => {
      const reply = replies.get(init?.method + ' ' + new URL(String(url)).pathname)
      assert.ok(reply)
      return Response.json(reply)
    },
  }))
  assert.deepEqual((await client.call('records.enrolment.batch')).data, batch)
  assert.deepEqual((await client.call('enrolment.ingestion.submitChunk', { path: { run_id: runId } })).data, submission)
  assert.deepEqual((await client.call('enrolment.ingestion.chunkReceipt', { path: { run_id: runId, chunk_index: 0 } })).data, receipt)
})
