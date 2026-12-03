import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { generate } from '../generate.ts'
import { Transport } from '../core.ts'

test('BReg generated inputs carry the Batch and ingestion reason in the request header', async t => {
  const batchPath = '/v1/records/entries:batch'
  const listPath = '/v1/records/entries/ingestion-runs'
  const run = '00000000-0000-4000-8000-000000000001'
  const runPath = listPath + '/{run_id}'
  const chunkPath = runPath + '/chunks'
  const receiptPath = chunkPath + '/{chunk_index}/receipt'
  const cancelPath = runPath + '/cancel'
  const reason = {
    in: 'header', name: 'Registry-Access-Reason', required: false,
    schema: { type: 'string', minLength: 1, maxLength: 684, pattern: '^[A-Za-z0-9_-]+$' },
  }
  const responses = {
    200: { description: 'Accepted', content: { 'application/json': { schema: { type: 'string' } } } },
  }
  const bodySchema = { required: true, content: {
    'application/json': { schema: { type: 'object', properties: {
      items: { type: 'array', items: { type: 'string' } },
    }, required: ['items'] } },
  } }
  const requiredReason = { ...reason, required: true }
  const runParameter = { in: 'path', name: 'run_id', required: true, schema: { type: 'string', format: 'uuid' } }
  const chunkParameter = { in: 'path', name: 'chunk_index', required: true, schema: { type: 'integer', minimum: 0 } }
  const document = {
    openapi: '3.1.0',
    info: { title: 'Reason fixture' },
    paths: {
      [batchPath]: { post: {
        operationId: 'batchEntries',
        'x-registry-operation': 'batch',
        parameters: [reason, {
          in: 'header', name: 'Idempotency-Key', required: true,
          schema: { type: 'string', minLength: 1, maxLength: 256 },
        }],
        requestBody: {
          required: true,
          content: { 'application/json': { schema: {
            type: 'object', required: ['items'],
            properties: { items: { type: 'array', items: { type: 'string' } } },
          } } },
        },
        responses,
      } },
      [listPath]: {
        get: { operationId: 'listEntryRuns', parameters: [requiredReason], responses },
        post: { operationId: 'createEntryRun', parameters: [requiredReason], requestBody: bodySchema, responses },
      },
      [runPath]: { get: {
        operationId: 'readEntryRun', parameters: [runParameter, requiredReason], responses,
      } },
      [chunkPath]: { post: {
        operationId: 'submitEntryChunk', parameters: [runParameter, requiredReason], requestBody: bodySchema, responses,
      } },
      [receiptPath]: { get: {
        operationId: 'readEntryReceipt', parameters: [runParameter, chunkParameter, requiredReason], responses,
      } },
      [cancelPath]: { post: {
        operationId: 'cancelEntryRun', parameters: [runParameter, requiredReason], responses,
      } },
    },
  }
  const output = generate(JSON.stringify(document), {
    breg: true,
    coreImport: fileURLToPath(new URL('../core.ts', import.meta.url)),
    schemaImport: fileURLToPath(new URL('../schema.ts', import.meta.url)),
  })
  assert.match(output, /"batchEntries": \{ input:.*headers\?: \{ "Registry-Access-Reason"\?: \(string\)/u)
  const ingestion = [
    'listEntryRuns', 'createEntryRun', 'readEntryRun',
    'submitEntryChunk', 'readEntryReceipt', 'cancelEntryRun',
  ] as const
  for (const operation of ingestion) {
    const declaration = output.split('\n').find(line => line.includes(`"${operation}": { input:`))
    assert.match(declaration ?? '', /headers: \{ "Registry-Access-Reason": \(string\)/u)
  }

  const dir = mkdtempSync(join(tmpdir(), 'breg-access-reason-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'client.ts')
  writeFileSync(file, output)
  const { Client } = await import(file)
  const seen: Array<{ url: string; headers: Headers; body: BodyInit | null | undefined }> = []
  const client = new Client(new Transport({
    baseUrl: 'https://registry.example/tenant',
    token: () => 'fixture',
    fetch: async (url, init) => {
      seen.push({ url: String(url), headers: new Headers(init?.headers), body: init?.body })
      return Response.json('accepted')
    },
  }))
  const header = 'Registry-Access-Reason'
  const encoded = Buffer.from('Review 🧭', 'utf8').toString('base64url')
  const body = { items: ['entry'] }
  await client.call('batchEntries', { body, idempotencyKey: 'fixture-first', headers: { [header]: encoded } })
  await client.call('batchEntries', { body, idempotencyKey: 'fixture-second' })
  const headers = { [header]: encoded }
  const path = { run_id: run }
  await client.call('listEntryRuns', { headers })
  await client.call('createEntryRun', { headers, body })
  await client.call('readEntryRun', { headers, path })
  await client.call('submitEntryChunk', { headers, path, body })
  await client.call('readEntryReceipt', { headers, path: { ...path, chunk_index: 0 } })
  await client.call('cancelEntryRun', { headers, path })

  assert.deepEqual(seen.map(request => request.headers.get(header)), [
    encoded, null, encoded, encoded, encoded, encoded, encoded, encoded,
  ])
  assert.deepEqual(seen.map(request => new URL(request.url).pathname), [
    '/tenant' + batchPath, '/tenant' + batchPath, '/tenant' + listPath, '/tenant' + listPath,
    '/tenant' + runPath.replace('{run_id}', run),
    '/tenant' + chunkPath.replace('{run_id}', run),
    '/tenant' + receiptPath.replace('{run_id}', run).replace('{chunk_index}', '0'),
    '/tenant' + cancelPath.replace('{run_id}', run),
  ])
  assert.ok(seen.every(request => new URL(request.url).search === ''))
  for (const request of seen.filter(request => request.body !== undefined)) {
    assert.deepEqual(JSON.parse(String(request.body)), body)
  }
})
