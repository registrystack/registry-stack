import test, { type TestContext } from 'node:test'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { generate } from '../generate.ts'
import { settlementSource } from './fixtures/breg-settlement.ts'
import { make } from './helpers.ts'
import assert from 'node:assert/strict'
import { allPages, RegistryError, Transport, type Answer, type ClientOptions } from '../core.ts'
import { Client } from '../generated/breg-minimal.ts'
import { Client as FacilityClient } from '../generated/breg-facility.ts'

const id = '00000000-0000-4000-8000-000000000001'
const input = { contactId: id, email: 'alice@example.org' }
const meta = { datasetId: 'directory', recordTypeId: 'contact', registryId: 'local-directory' }
const json = (body: unknown) => Response.json(body)

test('BReg continuation keeps the same route and just the profile and cursor', async () => {
  let count = 0
  const client = make(Client, {
    baseUrl: 'http://localhost', token: () => 'fixture',
    fetch: async url => {
      const parsed = new URL(String(url))
      assert.equal(parsed.pathname, '/v1/records/contacts')
      if (++count === 1) {
        assert.equal(parsed.searchParams.get('limit'), '1')
        assert.equal(parsed.searchParams.get('$filter'), "name eq 'Alice'")
      } else {
        assert.deepEqual([...parsed.searchParams], [['accessProfile', 'directory-editor'], ['cursor', 'opaque+/=']])
      }
      return json({ items: [], meta, pageInfo: { nextCursor: count === 1 ? 'opaque+/=' : null } })
    },
  })
  await allPages(cursor => client.records_contact_listPage({
    query: { accessProfile: 'directory-editor', limit: 1, $filter: "name eq 'Alice'" },
  }, cursor))
  assert.equal(count, 2)
})

test('BReg trusts only the current problem code and type together', async () => {
  for (const [code, leaf, accepted] of [
    ['resource.not-found', 'not-found', true],
    ['resource.not_found', 'not_found', false],
    ['resource.not-found', 'not_found', false],
    ['resource.not_found', 'not-found', false],
  ] as const) {
    const client = make(Client, {
      baseUrl: 'http://localhost', token: () => 'fixture',
      fetch: async () => new Response(JSON.stringify({
        code, type: 'https://id.registrystack.org/problems/registry-breg/resource/not-found'.replace('not-found', leaf),
        title: 'Not Found', status: 404, detail: 'The requested resource was not found.',
        traceId: '1'.repeat(32),
      }), { status: 404, headers: { 'Content-Type': 'application/problem+json' } }),
    })
    await assert.rejects(client.read('contact', id), (error: unknown) => {
      assert.ok(error instanceof RegistryError)
      assert.equal(error.status, 404)
      assert.equal(error.problem?.code, accepted ? code : undefined)
      return true
    })
  }
})

test('BReg resends the exact key, input and target conditions', async () => {
  const preconditions = { contactId: { ifMatch: '"revision-1"' } }
  const receipt = {
    action: 'update-contact-email', applicationId: id,
    results: { 'contact-email': { recordType: 'contact', recordId: id, revision: 2 } },
  }
  let writes = 0
  const ledger = new Map<string, string>()
  const client = make(Client, {
    baseUrl: 'https://registry.example.org', token: () => 'fixture',
    fetch: async (url, request) => {
      const headers = new Headers(request?.headers)
      const body = String(request?.body)
      if (String(url).endsWith('/target-conditions')) {
        assert.deepEqual(JSON.parse(body), { input: { contactId: id } })
        assert.equal(headers.has('idempotency-key'), false)
        return json({ preconditions })
      }
      const key = headers.get('idempotency-key')!
      assert.ok(key)
      assert.deepEqual(JSON.parse(body).preconditions, preconditions)
      const previous = ledger.get(key)
      if (previous && previous !== body) {
        return new Response(JSON.stringify({ title: 'Conflict', type: 'https://id.registrystack.org/problems/registry-breg/idempotency/key-reused',
          code: 'idempotency.key-reused', status: 409, detail: 'The key is already in use.', traceId: '1'.repeat(32) }),
        { status: 409, headers: { 'Content-Type': 'application/problem+json' } })
      }
      if (previous === undefined) {
        writes++
        ledger.set(key, body)
      }
      return json(receipt)
    },
  })
  assert.deepEqual(await client.targetConditions('update-contact-email', { contactId: id }), preconditions)
  const first = await client.invoke('update-contact-email', input, { preconditions })
  assert.match(first.idempotencyKey!, /^[a-f0-9-]{36}$/u)
  const options = { preconditions, idempotencyKey: first.idempotencyKey }
  assert.deepEqual((await client.invoke('update-contact-email', input, options)).data, first.data)
  await assert.rejects(client.invoke('update-contact-email', { ...input, email: 'bob@example.org' }, options),
    { status: 409, kind: 'refused', code: 'idempotency.key-reused', idempotencyKey: first.idempotencyKey })
  assert.equal(writes, 1)
})

test('BReg looks up the original command as a read on the same Action route', async () => {
  const command = { input, preconditions: { contactId: { ifMatch: '"revision-1"' } } }
  let tokens = 0
  const requests: unknown[] = []
  const client = make(Client, {
    baseUrl: 'https://registry.example.org', token: () => { tokens++; return 'fixture' },
    writeIdempotencyKey: () => 'new-write',
    fetch: async (url, request, operation) => {
      requests.push([new URL(String(url)).pathname, operation?.mutating,
        new Headers(request?.headers).get('idempotency-key'), JSON.parse(String(request?.body))])
      return json({ action: 'update-contact-email', applicationId: id,
        results: { 'contact-email': { recordType: 'contact', recordId: id, revision: 2 } } })
    },
  })
  const operation = 'actions.update-contact-email.invoke'
  const body = { lookupReceipt: command }
  const observation = { observeReceipt: command }
  await assert.rejects(client.call(operation, { body: observation } as never),
    { name: 'TypeError', message: 'Receipt lookup requires its original idempotency key' })
  await assert.rejects(client.call(operation, { body: { ...body, ...observation }, idempotencyKey: 'original' } as never),
    { name: 'TypeError', message: 'Receipt lookup takes only the original command' })
  await assert.rejects(client.call(operation, { body } as never),
    { name: 'TypeError', message: 'Receipt lookup requires its original idempotency key' })
  await assert.rejects(client.call(operation, { body: { ...command, ...body }, idempotencyKey: 'original' } as never),
    { name: 'TypeError', message: 'Receipt lookup takes only the original command' })
  assert.equal(tokens, 0)
  await client.call(operation, { body, idempotencyKey: 'original' })
  await client.call(operation, { body: observation, idempotencyKey: 'original' })
  await client.invoke('update-contact-email', input, { preconditions: command.preconditions })
  assert.deepEqual(requests, [
    ['/v1/actions/update-contact-email', false, 'original', body],
    ['/v1/actions/update-contact-email', false, 'original', observation],
    ['/v1/actions/update-contact-email', true, 'new-write', command],
  ])
})

test('BReg classifies Action calls by the fields with JSON values', async () => {
  const command = { input, preconditions: { contactId: { ifMatch: '"revision-1"' } } }
  const requests: unknown[] = []
  const client = make(Client, {
    baseUrl: 'https://registry.example.org',
    writeIdempotencyKey: () => 'new-write',
    fetch: async (_url, request, operation) => {
      requests.push([operation?.mutating, new Headers(request?.headers).get('idempotency-key'),
        JSON.parse(String(request?.body))])
      return json({ action: 'update-contact-email', applicationId: id,
        results: { 'contact-email': { recordType: 'contact', recordId: id, revision: 2 } } })
    },
  })
  const operation = 'actions.update-contact-email.invoke'
  await client.call(operation, { body: { ...command, observeReceipt: undefined, lookupReceipt: undefined } })
  await client.call(operation, { body: { lookupReceipt: undefined, observeReceipt: command, input: undefined }, idempotencyKey: 'original' })
  await client.call(operation, { body: { observeReceipt: undefined, lookupReceipt: command }, idempotencyKey: 'original' })
  assert.deepEqual(requests, [
    [true, 'new-write', command],
    [false, 'original', { observeReceipt: command }],
    [false, 'original', { lookupReceipt: command }],
  ])
})

test('BReg refuses missing receipt commands before acquiring a token or choosing a write key', async () => {
  const calls: string[] = []
  const client = make(Client, {
    baseUrl: 'https://registry.example.org',
    token: () => { calls.push('token'); return 'fixture' },
    writeIdempotencyKey: () => { calls.push('write'); return 'new-write' },
    fetch: async () => { calls.push('fetch'); return new Response(null, { status: 503 }) },
  })
  for (const field of ['lookupReceipt', 'observeReceipt']) {
    for (const body of [
      { [field]: undefined },
      { [field]: undefined, input: undefined },
      { [field]: undefined, input: null },
      { [field]: undefined, input: { toJSON: () => undefined } },
      { [field]: null, input },
      { [field]: { toJSON: () => undefined } },
      Object.defineProperty({ input }, field, { value: { input } }),
      Object.create({ [field]: { input } }, { input: { value: input, enumerable: true } }),
    ]) {
      await assert.rejects(client.call('actions.update-contact-email.invoke', { body, idempotencyKey: 'original' }), TypeError)
    }
  }
  assert.deepEqual(calls, [])
})

test('BReg preserves a receipt-absent observation without retrying the Action', async () => {
  let requests = 0
  const client = make(Client, {
    baseUrl: 'https://registry.example.org',
    fetch: async () => {
      requests++
      return new Response(JSON.stringify({
        code: 'action.receipt-absent', type: 'https://id.registrystack.org/problems/registry-breg/action/receipt-absent',
        title: 'Conflict', status: 409, detail: 'No receipt was held.', traceId: '1'.repeat(32),
      }), { status: 409, headers: { 'Content-Type': 'application/problem+json' } })
    },
  })
  const command = { input, preconditions: { contactId: { ifMatch: '"revision-1"' } } }
  await assert.rejects(client.call('actions.update-contact-email.invoke', {
    body: { observeReceipt: command }, idempotencyKey: 'original',
  }), { status: 409, kind: 'refused', code: 'action.receipt-absent', outcomeUnknown: false })
  assert.equal(requests, 1)
})

test('the static BReg client permits observation but refuses unadvertised settlement before dispatch', async () => {
  const operation = 'actions.update-contact-email.invoke'
  const command = { input, preconditions: { contactId: { ifMatch: '"revision-1"' } } }
  const sent: unknown[] = []
  let tokens = 0
  const client = make(Client, {
    baseUrl: 'https://registry.example.org', token: () => { tokens++; return 'fixture' },
    writeIdempotencyKey: () => assert.fail('receipt operations must keep the original key'),
    fetch: async (_url, request, route) => {
      sent.push([route?.mutating, new Headers(request?.headers).get('idempotency-key'), JSON.parse(String(request?.body))])
      return json({ action: 'update-contact-email', applicationId: id,
        results: { 'contact-email': { recordType: 'contact', recordId: id, revision: 2 } } })
    },
  })
  const body = { observeReceipt: command }
  // @ts-expect-error the project contract does not advertise settlement
  await assert.rejects(client.call(operation, { body: { settleReceipt: command }, idempotencyKey: 'chosen' }),
    /Unsupported Action receipt operation/u)
  // @ts-expect-error observation requires the original key
  await assert.rejects(client.call(operation, { body }), /original idempotency key/u)
  assert.equal(tokens, 0)
  const result = await client.call(operation, { body, idempotencyKey: 'chosen' })
  assert.equal(result.data.action, 'update-contact-email')
  assert.deepEqual(sent, [[false, 'chosen', body]])
})

async function actionClient(t: TestContext, source: string) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-action-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'client.ts')
  writeFileSync(file, generate(source, {
    breg: true, coreImport: fileURLToPath(new URL('../core.ts', import.meta.url)),
    schemaImport: fileURLToPath(new URL('../schema.ts', import.meta.url)),
  }))
  return (await import(file)).Client
}

test('BReg refuses a receipt envelope when the Action accepts only its command', async t => {
  const source = JSON.parse(readFileSync(new URL('../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8'))
  const media = source.paths['/v1/actions/update-contact-email'].post.requestBody.content['application/json']
  media.schema = media.schema.oneOf[0]
  const CommandClient = await actionClient(t, JSON.stringify(source))
  let tokens = 0
  const client = new CommandClient(new Transport({
    baseUrl: 'https://registry.example.org', token: () => { tokens++; return 'fixture' },
    fetch: async () => assert.fail('an unsupported envelope must not dispatch'),
  }))
  for (const name of ['lookupReceipt', 'observeReceipt', 'settleReceipt']) {
    const body = { [name]: { input, preconditions: { contactId: { ifMatch: '"revision-1"' } } } }
    await assert.rejects(client.call('actions.update-contact-email.invoke', { body, idempotencyKey: 'chosen' }),
      /Unsupported Action receipt operation/u)
  }
  assert.equal(tokens, 0)
})

test('BReg distinguishes receipt observation from settlement and never chooses a replacement key', async t => {
  const LiveClient = await actionClient(t, settlementSource())
  const operation = 'actions.update-contact-email.invoke'
  const command = { input, preconditions: { contactId: { ifMatch: '"revision-1"' } } }
  const sent: unknown[] = []
  let tokens = 0
  const client = new LiveClient(new Transport({
    baseUrl: 'https://registry.example.org', token: () => { tokens++; return 'fixture' },
    writeIdempotencyKey: () => assert.fail('receipt operations must keep the original key'),
    fetch: async (url, request, route) => {
      const parsed = new URL(String(url))
      assert.equal(parsed.pathname, '/v1/actions/update-contact-email')
      assert.equal(parsed.searchParams.get('accessProfile'), 'directory-editor')
      assert.equal(request?.method, 'POST')
      const body = JSON.parse(String(request?.body))
      sent.push([route?.mutating, new Headers(request?.headers).get('idempotency-key'), body])
      if (body.observeReceipt) return Response.json({
        title: 'Conflict', type: 'https://id.registrystack.org/problems/registry-breg/action/receipt-absent',
        code: 'action.receipt-absent', status: 409, detail: 'No receipt is currently held.', traceId: '1'.repeat(32),
      }, { status: 409, headers: { 'content-type': 'application/problem+json' } })
      if (sent.length === 2) throw new Error('lost settlement reply')
      return json({ settlement: 'prevented' })
    },
  }))
  const observe = { observeReceipt: command }
  const settle = { settleReceipt: command }
  for (const body of [
    { settleReceipt: undefined }, { settleReceipt: null }, { settleReceipt: [] },
    { settleReceipt: { toJSON: () => undefined } },
    Object.defineProperty({ input }, 'settleReceipt', { value: command }),
    Object.create(settle, { input: { value: input, enumerable: true } }),
  ]) {
    await assert.rejects(client.call(operation, { body, idempotencyKey: 'chosen' }), TypeError)
  }
  for (const body of [observe, settle]) {
    await assert.rejects(client.call(operation, { body }), /original idempotency key/u)
    await assert.rejects(client.call(operation,
      { body: { ...body, lookupReceipt: command }, idempotencyKey: 'chosen' }), /only the original command/u)
  }
  assert.equal(tokens, 0)
  assert.deepEqual(sent, [])
  const original = { query: { accessProfile: 'directory-editor' }, idempotencyKey: 'chosen' }
  await assert.rejects(client.call(operation, { ...original, body: { ...observe, settleReceipt: undefined } }),
    { status: 409, code: 'action.receipt-absent', outcomeUnknown: false })
  await assert.rejects(client.call(operation, { ...original, body: { ...settle, observeReceipt: undefined } }),
    { kind: 'unreachable', outcomeUnknown: true, idempotencyKey: 'chosen' })
  assert.deepEqual(sent, [[false, 'chosen', observe], [true, 'chosen', settle]])
  const result = await client.call(operation, { ...original, body: settle })
  assert.deepEqual(result.data, { settlement: 'prevented' })
  assert.deepEqual(sent, [[false, 'chosen', observe], [true, 'chosen', settle], [true, 'chosen', settle]])
})

test('invoke never reads target conditions itself', async () => {
  const routes: string[] = []
  const bodies: unknown[] = []
  const refusal = { title: 'Precondition Required', code: 'precondition.required', status: 428 }
  const client = make(Client, {
    baseUrl: 'https://registry.example.org', token: () => 'fixture',
    fetch: async (url, request) => {
      routes.push(new URL(String(url)).pathname)
      bodies.push(JSON.parse(String(request?.body)))
      if (JSON.parse(String(request?.body)).preconditions === undefined) {
        return new Response(JSON.stringify(refusal), { status: 428, headers: { 'Content-Type': 'application/problem+json' } })
      }
      return json({ action: 'update-contact-email', applicationId: id,
        results: { 'contact-email': { recordType: 'contact', recordId: id, revision: 2 } } })
    },
  })
  const preconditions = { contactId: { ifMatch: '"revision-1"' } }
  await client.invoke('update-contact-email', input, { preconditions })
  await assert.rejects(client.invoke('update-contact-email', input, {} as never), { status: 428 })
  assert.deepEqual(routes, ['/v1/actions/update-contact-email', '/v1/actions/update-contact-email'])
  assert.deepEqual(bodies, [{ input, preconditions }, { input }])
})

function typeChecks(client: Client, facility: FacilityClient) {
  // @ts-expect-error Action IDs are project-defined.
  client.invoke('other', input, {})
  // @ts-expect-error input names are project-defined.
  client.targetConditions('update-contact-email', { contact: id })
  // @ts-expect-error this Action requires preconditions.
  client.invoke('update-contact-email', input)
  // @ts-expect-error this Action has no preconditions.
  facility.invoke('register-facility', {} as never, { preconditions: {} })
  // @ts-expect-error access profiles are operation-specific.
  client.call('records.contact.list', { query: { accessProfile: 'missing' } })
  // @ts-expect-error the operation does not exist on this project.
  client.call('records.user.list')
  client.records_contact_listPage().then(page => {
    // @ts-expect-error record fields are project-defined.
    return page.items[0]?.domainData.missing
  })
  client.call('getHealth')
  client.call('headHealth')
  client.call('getReady')
  client.call('headReady')
  client.call('getOpenApiDocument', { query: { accessProfile: 'directory-editor' } })
  client.call('getRegistryMetadata', { query: { accessProfile: 'directory-editor' } })
  client.call('getRecordTypeSchema', { path: { record_type_id: 'contact' }, query: { accessProfile: 'directory-editor' } })
  facility.call('getRecordTypeSchema', { path: { record_type_id: 'facility' }, query: { accessProfile: 'facility-reader' } })
  // @ts-expect-error record_type_id is required on getRecordTypeSchema.
  client.call('getRecordTypeSchema')
  // @ts-expect-error QGIS adapter routes are omitted from generated BReg clients.
  facility.call('getGisLanding')
}
void typeChecks

test('invoke refuses a reviewed Action before dispatch and points to proposals', async () => {
  const client = make(FacilityClient, { baseUrl: 'https://registry.example.org', token: () => 'fixture',
    fetch: async () => assert.fail('a reviewed Action must not dispatch from invoke'),
  })
  // @ts-expect-error reviewed Actions start a proposal
  await assert.rejects(client.invoke('correct-address', {}), {
    name: 'TypeError', message: 'This Action starts a proposal. Use proposals to start it.',
  })
})

const exampleBaseUrl = 'https://registry.example.org'

interface ProbeMetadataClient {
  call(operation: 'getHealth'): Promise<Answer<{ status: 'alive' }>>
  call(operation: 'headHealth' | 'headReady'): Promise<Answer<undefined>>
  call(operation: 'getReady'): Promise<Answer<{ status: 'ready'; posture: 'development' | 'production'; developmentSettings: Array<{ code: string; pointer?: string }> }>>
  call(operation: 'getOpenApiDocument', options?: { query?: { accessProfile?: string } }): Promise<Answer<{ openapi: '3.1.0' }>>
  call(operation: 'getRegistryMetadata', options?: { query?: { accessProfile?: string } }): Promise<Answer<{ metadataVersion: '2' }>>
  call(operation: 'getRecordTypeSchema', options: { path: { record_type_id: string }; query?: { accessProfile?: string } }): Promise<Answer<{ type: 'object' }>>
}

const bregClients: ReadonlyArray<{
  name: string
  recordType: string
  profile: string
  build: (options: ClientOptions) => ProbeMetadataClient
}> = [
  { name: 'minimal', recordType: 'contact', profile: 'directory-editor', build: options => make(Client, options) },
  { name: 'facility', recordType: 'facility', profile: 'facility-reader', build: options => make(FacilityClient, options) },
]

test('BReg GET and HEAD probes work without credentials and require empty HEAD success', async () => {
  const alive = { status: 'alive' }
  const ready = { status: 'ready', posture: 'production', developmentSettings: [] }
  const notReady = {
    type: 'https://id.registrystack.org/problems/registry-breg/runtime/not-ready',
    title: 'Service Unavailable', status: 503, code: 'runtime.not-ready',
    detail: 'Runtime is not ready.', traceId: '1'.repeat(32),
  }

  for (const mode of ['no-token', 'unused-token'] as const) {
    let tokenCalls = 0
    let readyUnavailable = false
    let nonEmptyHead = false
    let dispatches = 0
    const options: ClientOptions = {
      baseUrl: exampleBaseUrl,
      ...(mode === 'unused-token' ? { token: () => { tokenCalls++; return assert.fail('probe must not request credentials') } } : {}),
      fetch: async (url, init, operation) => {
        const { pathname } = new URL(String(url))
        const headers = new Headers(init?.headers)
        const method = init?.method ?? ''
        assert.equal(operation?.mutating, false)
        assert.equal(init?.credentials, 'omit')
        assert.equal(headers.has('authorization'), false)
        assert.equal(headers.has('registry-client'), false)
        dispatches++
        if (pathname === '/health' && method === 'GET') return json(alive)
        if (pathname === '/health' && method === 'HEAD') return new Response(nonEmptyHead ? 'unexpected' : null, { status: 200 })
        if (pathname === '/ready' && method === 'HEAD') return new Response(null, { status: readyUnavailable ? 503 : 200 })
        if (pathname === '/ready' && method === 'GET') {
          if (!readyUnavailable) return json(ready)
          return new Response(JSON.stringify(notReady), {
            status: 503,
            headers: { 'Content-Type': 'application/problem+json', traceparent: '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01' },
          })
        }
        return assert.fail('unexpected probe route ' + method + ' ' + pathname)
      },
    }

    for (const { name, build } of bregClients) {
      const client = build(options)
      readyUnavailable = false
      nonEmptyHead = false

      const health = await client.call('getHealth')
      assert.equal(health.status, 200, name)
      assert.deepEqual(health.data, alive, name)

      const headHealth = await client.call('headHealth')
      assert.equal(headHealth.status, 200, name)
      assert.equal(headHealth.data, undefined, name)

      const readiness = await client.call('getReady')
      assert.equal(readiness.status, 200, name)
      assert.deepEqual(readiness.data, ready, name)

      const headReady = await client.call('headReady')
      assert.equal(headReady.status, 200, name)
      assert.equal(headReady.data, undefined, name)

      nonEmptyHead = true
      await assert.rejects(client.call('headHealth'), { name: 'RegistryError', kind: 'unexpected', reason: 'schema', outcomeUnknown: false })
      nonEmptyHead = false

      readyUnavailable = true
      await assert.rejects(client.call('getReady'), {
        name: 'RegistryError', kind: 'unreachable', reason: 'status', status: 503, code: 'runtime.not-ready', outcomeUnknown: false,
      })
      await assert.rejects(client.call('headReady'), {
        name: 'RegistryError', kind: 'unreachable', reason: 'status', status: 503, outcomeUnknown: false,
      })
    }
    assert.equal(tokenCalls, 0, mode)
    assert.equal(dispatches, 14, mode)
  }
})

test('BReg protected metadata retains bearer auth and accessProfile query behavior', async () => {
  const syntheticToken = 'fixture'
  const expectedAuth = 'Bearer ' + syntheticToken
  const openApiDoc = {
    openapi: '3.1.0', info: { title: 'fixture', version: '1.0.0' },
    servers: [{ url: exampleBaseUrl }], paths: {}, components: { schemas: {}, securitySchemes: {} },
  }
  const registryMetadata = {
    id: 'fixture', version: '1.0.0', revision: 'sha256:' + 'a'.repeat(64),
    metadataVersion: '2', recordTypes: [], operations: [],
  }

  for (const { name, recordType, profile: defaultProfile, build } of bregClients) {
    let tokenCalls = 0
    const seen: Array<{ pathname: string; accessProfile: string | null }> = []
    const recordTypeSchema = {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      $id: 'urn:breg:record-type:' + recordType,
      type: 'object', additionalProperties: false, properties: {}, required: [], 'x-registry-mutationMode': 'mutable',
    }
    const baseOptions: ClientOptions = {
      baseUrl: exampleBaseUrl,
      token: () => { tokenCalls++; return syntheticToken },
      fetch: async (url, init, operation) => {
        const parsed = new URL(String(url))
        const headers = new Headers(init?.headers)
        assert.equal(init?.method, 'GET')
        assert.equal(operation?.mutating, false)
        assert.ok(headers.get('authorization') === expectedAuth, 'expected bearer authorization header')
        seen.push({ pathname: parsed.pathname, accessProfile: parsed.searchParams.get('accessProfile') })
        if (parsed.pathname === '/openapi.json') return json(openApiDoc)
        if (parsed.pathname === '/v1/registry') return json(registryMetadata)
        if (parsed.pathname === '/v1/schemas/' + recordType) return json(recordTypeSchema)
        return assert.fail('unexpected metadata route ' + parsed.pathname)
      },
    }
    const withDefault = build({ ...baseOptions, profile: defaultProfile })
    const withoutDefault = build(baseOptions)

    assert.deepEqual((await withDefault.call('getOpenApiDocument')).data, openApiDoc, name)
    assert.equal((await withDefault.call('getOpenApiDocument', { query: { accessProfile: 'explicit-profile' } })).status, 200, name)
    assert.deepEqual((await withDefault.call('getRegistryMetadata')).data, registryMetadata, name)
    assert.equal((await withoutDefault.call('getRegistryMetadata')).status, 200, name)
    assert.deepEqual((await withDefault.call('getRecordTypeSchema', { path: { record_type_id: recordType } })).data, recordTypeSchema, name)
    assert.deepEqual((await withoutDefault.call('getRecordTypeSchema', {
      path: { record_type_id: recordType }, query: { accessProfile: 'explicit-profile' },
    })).data, recordTypeSchema, name)

    assert.equal(tokenCalls, 6, name)
    assert.deepEqual(seen, [
      { pathname: '/openapi.json', accessProfile: defaultProfile },
      { pathname: '/openapi.json', accessProfile: 'explicit-profile' },
      { pathname: '/v1/registry', accessProfile: defaultProfile },
      { pathname: '/v1/registry', accessProfile: null },
      { pathname: '/v1/schemas/' + recordType, accessProfile: defaultProfile },
      { pathname: '/v1/schemas/' + recordType, accessProfile: 'explicit-profile' },
    ], name)
  }
})
