import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { Transport } from '../core.ts'
import { generate, checkOutput } from '../generate.ts'
import { settlementSource } from './fixtures/breg-settlement.ts'
import { Client as Adapter } from '../generated/adapter-dhis2-tracker.ts'

function document(schema: object) {
  return { openapi: '3.1.0', info: { title: 'fixture' }, components: { schemas: { Thing: schema } }, paths: {} }
}
for (const [schema, pointer] of [
  [{ type: 'object', patternProperties: { '^x': { type: 'string' } } }, 'patternProperties'],
  [{ type: 'object', properties: { value: {} } }, 'properties/value'],
  [{ type: 'object', properties: { value: { mystery: true } } }, 'properties/value/mystery'],
  [{ $ref: 'https://example.org/schema' }, '\\$ref'],
  [{ type: 'object', properties: { name: { type: 'string' } }, additionalProperties: { type: 'number' } }, 'additionalProperties'],
] as const) {
  test('refuses unsupported ' + pointer, () => {
    assert.throws(() => generate(JSON.stringify(document(schema))), new RegExp('/components/schemas/Thing/' + pointer))
  })
}
test('BReg refuses paths outside the route scheme', () => {
  const input = { ...document({ type: 'string' }), paths: { '/v1/foreign': {} } }
  assert.throws(() => generate(JSON.stringify(input), { breg: true }), /\/paths\/~1v1~1foreign/)
})
test('BReg preserves the action identifier on every generated action route', () => {
  const source = readFileSync(new URL('../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8')
    .replaceAll('update-contact-email', 'issue_permit')
    .replaceAll('register-contact', 'register_person-2')
  const output = generate(source, { breg: true })
  const definitions = definitionsOf(output)
  for (const [operation, suffix] of [['invoke', ''], ['availability', '/availability'], ['target-conditions', '/target-conditions']]) {
    assert.equal(definitions['actions.issue_permit.' + operation]!.path, '/v1/actions/issue_permit' + suffix)
  }
  assert.equal(definitions['actions.register_person-2.start']!.path, '/v1/actions/register_person-2/proposals')
  assert.match(output, /invoke\(action: "issue_permit",/u)
})
test('BReg bounds action IDs separately from record paths and action suffixes', () => {
  const generatePath = (path: string) => generate(JSON.stringify({ ...document({ type: 'string' }), paths: { [path]: {} } }), { breg: true })
  const longest = 'a' + '_'.repeat(63)
  assert.doesNotThrow(() => generatePath('/v1/actions/' + longest))
  for (const path of [
    '/v1/actions/' + longest + '1', '/v1/actions/2permit', '/v1/actions/_permit', '/v1/actions/issue_Permit',
    '/v1/actions/issue_permit/other', '/v1/actions/issue.permit', '/v1/records/event_permits',
  ]) assert.throws(() => generatePath(path), /outside BReg route scheme/u, path)
})
test('BReg generates batch Record Gets as read-only POSTs', () => {
  const path = '/v1/records/entries:get'
  const operation = { operationId: 'records.entry.get.many', 'x-registry-operation': 'get_many', responses: success }
  const input = { ...document({ type: 'string' }), paths: { [path]: { post: operation } } }
  const output = generate(JSON.stringify(input), { breg: true })
  assert.ok(output.includes(String.raw`\"mutating\":false`))
  const keyed = { ...operation, parameters: [{ in: 'header', name: 'Idempotency-Key', required: true, schema: { type: 'string' } }] }
  assert.throws(() => generate(JSON.stringify({ ...input, paths: { [path]: { post: keyed } } }), { breg: true }), /keyed read/u)
})

test('BReg generates mandate checks as unkeyed read-only POSTs', () => {
  const path = '/v1/mandate-checks'
  const operation = { operationId: 'mandate-checks.check', responses: success }
  const input = { ...document({ type: 'string' }), paths: { [path]: { post: operation } } }
  const definition = definitionsOf(generate(JSON.stringify(input), { breg: true }))[operation.operationId]!
  assert.equal(definition.method, 'POST')
  assert.equal(definition.path, path)
  assert.equal(definition.keyed, false)
  assert.equal(definition.mutating, false)
  const keyed = { ...operation, parameters: [keyHeader] }
  assert.throws(() => generate(JSON.stringify({ ...input, paths: { [path]: { post: keyed } } }), { breg: true }), /keyed read/u)
  const unsupported = { ...input, paths: { [path + '/check']: input.paths[path] } }
  assert.throws(() => generate(JSON.stringify(unsupported), { breg: true }), /outside BReg route scheme/u)
})

test('BReg generates a typed call for Record revision reads', () => {
  const path = '/v1/records/applications/{record_id}/revisions/{revision}'
  const input = { ...document({ type: 'string' }), paths: { [path]: { get: {
    operationId: 'readApplicationRevision',
    parameters: [
      { in: 'path', name: 'record_id', required: true, schema: { type: 'string', format: 'uuid' } },
      { in: 'path', name: 'revision', required: true, schema: { type: 'integer', minimum: 1 } },
    ],
    responses: { 200: { description: 'ok', content: { 'application/json': { schema: { type: 'string' } } } } },
  } } } }
  const output = generate(JSON.stringify(input), { breg: true })
  assert.match(output, /"readApplicationRevision": \{ input:.*"record_id": \(string\); "revision": \(number\)/u)
  assert.ok(output.includes(path))
  const unsupported = { ...input, paths: { [path.replace('{revision}', '{other}')]: input.paths[path] } }
  assert.throws(() => generate(JSON.stringify(unsupported), { breg: true }), /outside BReg route scheme/u)
})
test('BReg generates the typed mutation for submitting a Proposal additional form', () => {
  const path = '/v1/proposals/{proposal_id}/additional-forms/{form_id}'
  const operation = {
    operationId: 'proposals.add-form',
    parameters: [
      { in: 'path', name: 'proposal_id', required: true, schema: { type: 'string', format: 'uuid' } },
      { in: 'path', name: 'form_id', required: true, schema: { type: 'string' } },
      { in: 'header', name: 'If-Match', required: true, schema: { type: 'string' } },
      { in: 'header', name: 'Idempotency-Key', required: true, schema: { type: 'string' } },
    ],
    requestBody: { required: true, content: { 'application/json': { schema: {
      type: 'object', additionalProperties: false, required: ['input'], properties: {
        input: { type: 'object', additionalProperties: false, required: ['explanation'], properties: { explanation: { type: 'string' } } },
      },
    } } } },
    responses: success,
  }
  const input = { ...document({ type: 'string' }), paths: { [path]: { post: operation } } }
  const output = generate(JSON.stringify(input), { breg: true })
  assert.match(output, /"proposals\.add-form": \{ input:.*"proposal_id": \(string\); "form_id": \(string\).*body:.*"explanation": \(string\)/u)
  assert.ok(output.includes(String.raw`\"method\":\"POST\",\"path\":\"${path}\"`))
  assert.ok(output.includes(String.raw`\"keyed\":true`))
  assert.ok(output.includes(String.raw`\"mutating\":true`))
})

test('BReg accepts the route families emitted by the native fixture set', () => {
  for (const path of [
    '/v1/statistics/entry-counts/releases:definitions',
    '/v1/statistics/entry-counts/releases/{period}/versions',
    '/v1/external-refresh-plans/{plan}/source-changes',
    '/v1/external-views/licence-holder-indexed/holder/records',
    '/v1/external-views/licence-holder-indexed/holder/records/{root}',
    '/v1/external-views/licence-holder-indexed/holder/records/{root}/refresh',
    '/v1/proposals/{proposal_id}/additions/supporting',
    '/v1/proposals/{proposal_id}/additions/{addition_id}',
    '/v1/proposals/{proposal_id}/asks/{ask_id}/answer',
    '/v1/acting-for/parties',
    '/v1/mandate-checks',
  ]) assert.doesNotThrow(() => generate(JSON.stringify({ ...document({ type: 'string' }), paths: { [path]: {} } }), { breg: true }), path)
})

test('BReg requires one register on the acting-for parties page, even when empty', async t => {
  const source = readFileSync(new URL('../../../products/breg/examples/household-head/openapi.json', import.meta.url), 'utf8')
  const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
  const output = generate(source, {
    breg: true, coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts'),
  })
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-parties-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'client.ts')
  writeFileSync(file, output)
  const { Client } = await import(file)
  const { Transport, RegistryError } = await import('../core.ts')
  const empty = { parties: [], pageInfo: { hasMore: false, nextCursor: null } }
  let reply: unknown = empty
  const client = new Client(new Transport({
    baseUrl: 'https://registry.example', token: () => 'fixture',
    fetch: async () => Response.json(reply),
  }))
  const list = () => client.call('acting-for.parties.list')
  for (const invalid of [empty, { ...empty, register: 42 }]) {
    reply = invalid
    await assert.rejects(list(), (error: unknown) =>
      error instanceof RegistryError && error.kind === 'unexpected' && error.reason === 'schema')
  }
  const party = {
    party: '12345678-1234-4234-8234-123456789abc', recordType: 'household',
    sources: [{ recordType: 'membership', profiles: ['reader'] }],
  }
  for (const parties of [[], [party]]) {
    reply = { register: 'households', parties, pageInfo: empty.pageInfo }
    assert.deepEqual((await list()).data, reply)
  }
  // Response validation tolerates extra fields, so check the generated type for a per-party register.
  const page = output.split('\n').find(line => line.startsWith('export type Schema_BRegActingForPartiesPageV1 = '))
  assert.ok(page)
  assert.match(page, /"register": \(string\)/u)
  assert.doesNotMatch(page, /"register".*"register"/u)
})

test('BReg generates a CSV alternative on statistical releases', () => {
  const path = '/v1/statistics/entry-counts/releases/{period}'
  const operation = { operationId: 'publishedRelease', parameters: [
    { in: 'path', name: 'period', required: true, schema: { type: 'string' } },
  ], responses: { 200: { description: 'ok', content: { 'text/csv': { schema: { type: 'string' } } } } } }
  const input = { ...document({ type: 'string' }), paths: { [path]: { get: operation } } }
  assert.match(generate(JSON.stringify(input), { breg: true }), /WireText<"text\/csv">/u)
  const nonStatistic = { ...input, paths: { '/v1/records/entries': { get: { ...operation, parameters: [] } } } }
  assert.throws(() => generate(JSON.stringify(nonStatistic), { breg: true }), /unsupported success media/u)
})

test('BReg generates only the native batch patch value as unconstrained JSON', () => {
  const batchPatch = (field: string) => ({ type: 'object', properties: { items: { type: 'array', items: { oneOf: [
    { type: 'string', const: 'other' },
    { type: 'object', properties: { patch: { type: 'array', items: { type: 'object', properties: { [field]: true } } } } },
  ] } } } })
  const input = (field: string) => ({ ...document({ type: 'string' }), paths: {
    '/v1/records/entries:batch': { post: { operationId: 'batchEntries', responses: success,
      requestBody: { content: { 'application/json': { schema: batchPatch(field) } } } } },
  } })
  assert.ok(generate(JSON.stringify(input('value')), { breg: true }).includes('// Unconstrained JSON '))
  assert.throws(() => generate(JSON.stringify(input('extra')), { breg: true }), /outside the reviewed allowlist/u)
})
test('a generated module exports its Client over a Transport and no factory', () => {
  const output = generate(JSON.stringify({ ...document({ type: 'string' }), info: { title: 'licence-registry' } }))
  assert.match(output, /^export class Client \{$/mu)
  assert.match(output, /^  constructor\(transport: Transport\) \{$/mu)
  assert.doesNotMatch(output, /export function create\w*Client\b/u)
})
test('determinism and drift', () => {
  const source = JSON.stringify(document({ type: 'string' }))
  const output = generate(source)
  assert.match(output, /SHA-256 [a-f0-9]{64}/)
  assert.equal(generate(source), output)
  checkOutput(output, output, 'fixture')
  assert.throws(() => checkOutput(output, output + ' ', 'fixture'), /drift/i)
})

const success = { 200: { description: 'ok', content: { 'application/json': { schema: { type: 'string' } } } } }
function endpoint(operation: object, method = 'get') {
  return { ...document({ type: 'string' }), paths: { '/v1/example': { [method]: { operationId: 'example', responses: success, ...operation } } } }
}

const recordPath = '/v1/records/licences/{record_id}'
const patchMedia = 'application/json-patch+json'
for (const [scope, breg, path, method, media, property] of [
  ['on a custom record route', true, recordPath, 'patch', patchMedia, 'value'],
  ['in a non-BReg document', false, recordPath, 'patch', patchMedia, 'value'],
  ['on an attachment route', true, recordPath + '/attachments/proof', 'patch', patchMedia, 'value'],
  ['in a POST request', true, recordPath, 'post', patchMedia, 'value'],
  ['in an ordinary JSON request', true, recordPath, 'patch', 'application/json', 'value'],
  ['in another patch property', true, recordPath, 'patch', patchMedia, 'extra'],
] as const) {
  test('record patch schema ' + scope, () => {
    const schema = { type: 'array', items: { type: 'object', properties: { [property]: true } } }
    const operation = { operationId: 'update', responses: success, requestBody: { content: { [media]: { schema } } } }
    const source = { ...document({ type: 'string' }), paths: { [path]: { [method]: operation } } }
    const generateClient = () => generate(JSON.stringify(source), { breg })
    const pointer = '/paths/' + path.replaceAll('/', '~1') + '/' + method + '/requestBody/content/' +
      media.replaceAll('/', '~1') + '/schema/items/properties/' + property
    if (scope === 'on a custom record route') {
      assert.ok(generateClient().includes('// Unconstrained JSON ' + pointer))
    } else {
      assert.throws(generateClient, { message: pointer + ': unconstrained schema is outside the reviewed allowlist' })
    }
  })
}

for (const [name, location, schema] of [
  ['filter', 'query', { type: 'object', properties: { value: { type: 'string' } } }],
  ['session', 'cookie', { type: 'string' }],
  ['Authorization', 'header', { type: 'string' }],
  ['Cookie', 'header', { type: 'string' }],
  ['Idempotency-Key', 'header', { type: 'string' }],
] as const) {
  test('refuses unsupported parameter ' + name, () => {
    const value = endpoint({ parameters: [{ name, in: location, required: true, schema }] })
    assert.throws(() => generate(JSON.stringify(value)), /\/paths\/~1v1~1example\/get\/parameters\/0/u)
  })
}

test('refuses a required readOnly property through a request reference', () => {
  const value = endpoint({ requestBody: { required: true, content: { 'application/json': {
    schema: { $ref: '#/components/schemas/Thing' },
  } } } }, 'post')
  value.components.schemas.Thing = { type: 'object', required: ['id'], properties: { id: { type: 'string', readOnly: true } } }
  assert.throws(() => generate(JSON.stringify(value)), /\/components\/schemas\/Thing\/properties\/id/u)
})

test('refuses colliding page methods', () => {
  const page = {
    parameters: [{ name: 'cursor', in: 'query', schema: { type: 'string' } }],
    responses: { 200: { content: { 'application/json': { schema: { type: 'object', properties: {
      items: { type: 'array', items: { type: 'string' } }, nextCursor: { type: 'string' },
    } } } } } },
  }
  const value = { ...document({ type: 'string' }), paths: {
    '/v1/first': { get: { operationId: 'list-first', ...page } },
    '/v1/second': { get: { operationId: 'list_first', ...page } },
  } }
  assert.throws(() => generate(JSON.stringify(value)), /\/paths\/~1v1~1second\/get\/operationId/u)
})

function definitionsOf(output: string): Record<string, Record<string, unknown>> {
  const start = output.indexOf('const definitions')
  const block = output.slice(start, output.indexOf('\n])', start))
  return Object.fromEntries([...block.matchAll(/^ {2}\[("[^"]+"), JSON\.parse\((".*")\)\],$/gmu)]
    .map(([, id, json]) => [JSON.parse(id!), JSON.parse(JSON.parse(json!))]))
}
const keyHeader = { name: 'Idempotency-Key', in: 'header', required: true, schema: { type: 'string' } }

test('signed operations take the exact body bytes and are selected by their security scheme', () => {
  const body = { required: true, content: { 'application/json': { schema: { type: 'object' } } } }
  const empty = { 204: { description: 'done' } }
  const value = { ...document({ type: 'string' }),
    components: { schemas: { Thing: { type: 'string' } }, securitySchemes: {
      bearer: { type: 'http', scheme: 'bearer' },
      signature: { type: 'apiKey', in: 'header', name: 'webhook-signature' },
      other: { type: 'apiKey', in: 'header', name: 'x-api-key' },
    } },
    paths: {
      '/v1/events': { post: { operationId: 'receive', security: [{ signature: [] }], requestBody: body, responses: empty } },
      '/v1/either': { post: { operationId: 'either', security: [{ signature: [] }, { bearer: [] }], requestBody: body, responses: empty } },
      '/v1/key': { post: { operationId: 'keyed', security: [{ other: [] }], requestBody: body, responses: empty } },
      '/v1/plain': { post: { operationId: 'plain', requestBody: body, responses: empty } },
    } }
  const output = generate(JSON.stringify(value))
  const definitions = definitionsOf(output)
  assert.equal(definitions.receive!.signed, true)
  for (const id of ['either', 'keyed', 'plain']) assert.equal(definitions[id]!.signed, undefined, id)
  assert.match(output, /"receive": \{ input: CallOptions & \(\{ body: Uint8Array \}\)/u)
  assert.match(output, /"plain": \{ input: CallOptions & \(\{ body: \(Record<string, JsonValue>\) \}\)/u)
})

test('a receipt lookup keeps its classification when its operation is renamed', () => {
  const receipt = { parameters: [keyHeader], requestBody: { required: true, content: { 'application/json': { schema: { type: 'object' } } } },
    responses: { 200: { content: { 'application/json': { schema: { type: 'object' } } } } } }
  const notifications = (paths: object) => ({ ...document({ type: 'string' }), info: { title: 'Registry Notifications API' }, paths })
  const renamed = definitionsOf(generate(JSON.stringify(notifications({
    '/v1/messages/receipt': { post: { ...receipt, operationId: 'fetchOriginalAcceptance' } },
    '/v1/messages': { post: { ...receipt, operationId: 'submitMessage' } },
  }))))
  assert.deepEqual([renamed.fetchOriginalAcceptance!.requiresExistingKey, renamed.fetchOriginalAcceptance!.mutating], [true, false])
  assert.deepEqual([renamed.submitMessage!.requiresExistingKey, renamed.submitMessage!.mutating], [undefined, true])
  // The same operation spelling in another contract is not a receipt lookup there, and a keyed
  // read that is not listed stops the generator.
  assert.throws(() => generate(JSON.stringify({ ...document({ type: 'string' }), paths: {
    '/v1/messages/receipt': { post: { ...receipt, operationId: 'readMessageReceipt' } },
  } })), /\/paths\/~1v1~1messages~1receipt\/post: keyed read is not a listed receipt lookup/u)
  assert.throws(() => generate(JSON.stringify({ ...document({ type: 'string' }), paths: {
    '/v1/holds/lookup': { post: { ...receipt, operationId: 'readHoldReceipt' } },
  } })), /\/paths\/~1v1~1holds~1lookup\/post: keyed read is not a listed receipt lookup/u)
  assert.throws(() => generate(JSON.stringify(notifications({
    '/v1/messages': { post: { ...receipt, operationId: 'submitMessage' } },
  }))), /listed receipt lookup post \/v1\/messages\/receipt is missing/u)
})

test('the committed clients require original keys on exactly the dedicated receipt and settlement routes', () => {
  const found: string[] = []
  for (const name of ['adapter-dhis2-tracker', 'breg-facility', 'breg-minimal', 'casework', 'documents', 'evidence', 'notifications', 'booking', 'document-generation', 'flow']) {
    const output = readFileSync(new URL('../generated/' + name + '.ts', import.meta.url), 'utf8')
    for (const [id, definition] of Object.entries(definitionsOf(output))) {
      if (definition.requiresExistingKey) found.push(name + ':' + id)
    }
  }
  assert.deepEqual(found.sort(), [
    'booking:readAppointmentReceipt', 'casework:lookupReviewAcceptance',
    'documents:readDocumentGrantReceipt', 'documents:readDocumentReservationReceipt',
    'documents:settleDocumentGrant', 'documents:settleDocumentReservation',
    'notifications:readMessageReceipt', 'notifications:settleMessage',
  ])
})

test('Casework answer sources type both field maps and reject unexpected pattern sites', () => {
  const source = JSON.parse(readFileSync(new URL('../../../products/casework/generated/registry-casework.openapi.json', import.meta.url), 'utf8'))
  const output = generate(JSON.stringify(source))
  assert.match(output, /type Schema_AnswerSource = .*"question"\?: .*Record<string, Schema_ExternalId>.*"result"\?: .*Record<string, Schema_ExternalId>/u)
  const fields = source.components.schemas.AnswerSource.properties
  fields.extra = fields.question
  assert.throws(() => generate(JSON.stringify(source)), /AnswerSource\/properties\/extra\/patternProperties: unsupported pattern map/u)
})

test('Casework decisions name the exact answer for each role beside the display', () => {
  const source = JSON.parse(readFileSync(new URL('../../../products/casework/generated/registry-casework.openapi.json', import.meta.url), 'utf8'))
  const output = generate(JSON.stringify(source))
  assert.match(output, /type Schema_ReviewAnswerSubmission = .*"answers": .*Record<string, Schema_InputReviewAnswerReference>.*"display": JsonValue/u)
  const snapshot = source.components.schemas.ReviewAnswerSubmission.properties
  snapshot.extra = snapshot.display
  assert.throws(() => generate(JSON.stringify(source)), /ReviewAnswerSubmission\/properties\/extra: unconstrained schema/u)
})

test('Casework grouped answers type both field maps and reject unexpected pattern sites', () => {
  const source = JSON.parse(readFileSync(new URL('../../../products/casework/generated/registry-casework.openapi.json', import.meta.url), 'utf8'))
  const output = generate(JSON.stringify(source))
  assert.match(output, /type Schema_ReviewAnswerRole = .*"question"\?: .*Record<string, Schema_ExternalId>.*"result"\?: .*Record<string, Schema_ExternalId>/u)
  assert.match(output, /type Schema_ReviewGroupSnapshot = .*"display": JsonValue/u)
  const group = source.components.schemas.ReviewGroupSnapshot.properties
  group.unlisted = group.display
  assert.throws(() => generate(JSON.stringify(source)), /ReviewGroupSnapshot\/properties\/unlisted: unconstrained schema/u)
  delete group.unlisted
  const fields = source.components.schemas.ReviewAnswerRole.properties
  fields.extra = fields.question
  assert.throws(() => generate(JSON.stringify(source)), /ReviewAnswerRole\/properties\/extra\/patternProperties: unsupported pattern map/u)
})

test('page helpers are generated only for read operations', () => {
  const page = {
    parameters: [{ name: 'cursor', in: 'query', schema: { type: 'string' } }],
    responses: { 200: { content: { 'application/json': { schema: { type: 'object', properties: {
      items: { type: 'array', items: { type: 'string' } }, nextCursor: { type: 'string' },
    } } } } } },
  }
  const output = generate(JSON.stringify({ ...document({ type: 'string' }), paths: {
    '/v1/things': { get: { operationId: 'listThings', ...page }, post: { operationId: 'sweepThings', ...page } },
  } }))
  assert.match(output, /async listThingsPage\(/u)
  assert.doesNotMatch(output, /sweepThingsPage/u)
})

test('a BReg module always exports actionInputs, and generated comments hold no semicolon', () => {
  const output = generate(JSON.stringify(document({ type: 'string' })), { breg: true })
  assert.match(output, /^export const actionInputs = \{\} as const$/mu)
  for (const line of output.split('\n').filter(entry => entry.startsWith('//'))) assert.doesNotMatch(line, /;/u)
})

test('rejects patterns invalid under Unicode mode at the pattern pointer', () => {
  assert.throws(() => generate(JSON.stringify(document({ type: 'string', pattern: '\\q' }))),
    /\/components\/schemas\/Thing\/pattern/u)
})

test('availability input types come from the request schema independently of invoke metadata', () => {
  const source = JSON.parse(readFileSync(new URL('../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8'))
  delete source.paths['/v1/actions/update-contact-email']
  const output = generate(JSON.stringify(source), { breg: true })
  assert.match(output, /available\(action: "update-contact-email", input: \{ "contactId": \(string\); "email"\?: \(string\) \}/u)
})

function checkGeneratedTypes(source: string, checks: string, settings: Parameters<typeof generate>[1] = { breg: true }) {
  const entry = fileURLToPath(new URL('../generated/breg-minimal.ts', import.meta.url))
  const output = generate(source, { ...settings, coreImport: '../core.ts', schemaImport: '../schema.ts' }) + checks
  const options: ts.CompilerOptions = {
    strict: true, noEmit: true, skipLibCheck: true, types: [],
    target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.NodeNext, allowImportingTsExtensions: true,
  }
  const host = ts.createCompilerHost(options)
  const readFile = host.readFile
  host.readFile = name => name === entry ? output : readFile(name)
  assert.equal(ts.formatDiagnostics(ts.getPreEmitDiagnostics(ts.createProgram([entry], options, host)), host), '')
}

test('an Action with receipt lookup still requires its declared input and target conditions on invoke', () => {
  const source = JSON.parse(readFileSync(new URL('../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8'))
  source.paths['/v1/actions/update-contact-email'].post.requestBody.content['application/json'].schema.oneOf.reverse()
  checkGeneratedTypes(JSON.stringify(source), `
declare const client: Client
const input = { contactId: 'contact', email: 'alice@example.org' }
const preconditions = { contactId: { ifMatch: 'condition' } }
const command = { input, preconditions }
client.invoke('update-contact-email', input, { preconditions })
// @ts-expect-error only the operation call can look up a receipt
client.invoke('update-contact-email', { lookupReceipt: command }, { preconditions })
// @ts-expect-error the target condition must name the declared field
client.invoke('update-contact-email', input, { preconditions: { anotherId: { ifMatch: 'condition' } } })
client.call('actions.update-contact-email.invoke', { body: command })
client.call('actions.update-contact-email.invoke', { body: { lookupReceipt: command }, idempotencyKey: 'original' })
client.call('actions.update-contact-email.invoke', { body: { observeReceipt: command }, idempotencyKey: 'original' })
// @ts-expect-error an observation also requires the original key
client.call('actions.update-contact-email.invoke', { body: { observeReceipt: command } })
// @ts-expect-error an observation cannot also look up a receipt
client.call('actions.update-contact-email.invoke', { body: { observeReceipt: command, lookupReceipt: command }, idempotencyKey: 'original' })
// @ts-expect-error the project contract does not advertise settlement
client.call('actions.update-contact-email.invoke', { body: { settleReceipt: command }, idempotencyKey: 'original' })
// @ts-expect-error a receipt lookup requires the original key
client.call('actions.update-contact-email.invoke', { body: { lookupReceipt: command } })
// @ts-expect-error a lookup must repeat the conditions too
client.call('actions.update-contact-email.invoke', { body: { lookupReceipt: { input } }, idempotencyKey: 'original' })
// @ts-expect-error a lookup cannot also invoke the Action
client.call('actions.update-contact-email.invoke', { body: { ...command, lookupReceipt: command }, idempotencyKey: 'original' })
`)
})

test('a lookup-only Action does not acquire an observation operation', () => {
  const source = JSON.parse(readFileSync(new URL('../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8'))
  const action = source.paths['/v1/actions/update-contact-email'].post
  action.requestBody.content['application/json'].schema.oneOf.pop()
  checkGeneratedTypes(JSON.stringify(source), `
declare const client: Client
const input = { contactId: 'contact', email: 'alice@example.org' }
const command = { input, preconditions: { contactId: { ifMatch: 'condition' } } }
client.call('actions.update-contact-email.invoke', { body: { lookupReceipt: command }, idempotencyKey: 'original' })
// @ts-expect-error this Action supports only lookup
client.call('actions.update-contact-email.invoke', { body: { observeReceipt: command }, idempotencyKey: 'original' })
// @ts-expect-error this Action does not advertise settlement either
client.call('actions.update-contact-email.invoke', { body: { settleReceipt: command }, idempotencyKey: 'original' })
`)
})

test('a BReg Action advertising settlement takes its original key, input and conditions', () => {
  checkGeneratedTypes(settlementSource(), `
declare const client: Client
const input = { contactId: 'contact', email: 'alice@example.org' }
const command = { input, preconditions: { contactId: { ifMatch: 'condition' } } }
client.call('actions.update-contact-email.invoke', { body: { observeReceipt: command }, idempotencyKey: 'original' })
const answer = await client.call('actions.update-contact-email.invoke', { body: { settleReceipt: command }, idempotencyKey: 'original' })
// @ts-expect-error settlement cannot mint a new key
client.call('actions.update-contact-email.invoke', { body: { settleReceipt: command } })
// @ts-expect-error a read and a settlement cannot share a request
client.call('actions.update-contact-email.invoke', { body: { observeReceipt: command, settleReceipt: command }, idempotencyKey: 'original' })
// @ts-expect-error a settlement must repeat the target conditions too
client.call('actions.update-contact-email.invoke', { body: { settleReceipt: { input } }, idempotencyKey: 'original' })
if ('settlement' in answer.data) {
  const state: 'prevented' = answer.data.settlement
} else {
  const action: 'update-contact-email' = answer.data.action
}
`)
})

test('a BReg receipt lookup must wrap the same command under a required key', () => {
  const source = JSON.parse(readFileSync(new URL('../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8'))
  const action = source.paths['/v1/actions/update-contact-email'].post
  const lookup = action.requestBody.content['application/json'].schema.oneOf[1]
  const original = lookup.properties.lookupReceipt
  lookup.properties.lookupReceipt = { type: 'string' }
  assert.throws(() => generate(JSON.stringify(source), { breg: true }), /receipt lookup must wrap the Action command/u)
  lookup.properties.lookupReceipt = original
  const observe = action.requestBody.content['application/json'].schema.oneOf[2]
  observe.properties.observeReceipt = { type: 'string' }
  assert.throws(() => generate(JSON.stringify(source), { breg: true }), /receipt lookup must wrap the Action command/u)
  observe.properties.observeReceipt = original
  action.parameters = action.parameters.filter((entry: { name: string }) => entry.name.toLowerCase() !== 'idempotency-key')
  assert.throws(() => generate(JSON.stringify(source), { breg: true }), /receipt lookup needs a required Idempotency-Key/u)
})

test('a BReg settlement must wrap exactly the original Action command once', () => {
  const source = JSON.parse(settlementSource())
  const branches = source.paths['/v1/actions/update-contact-email'].post.requestBody.content['application/json'].schema.oneOf
  const settle = branches.find((branch: { properties?: { settleReceipt?: unknown } }) => branch.properties?.settleReceipt)
  branches.push(settle)
  assert.throws(() => generate(JSON.stringify(source), { breg: true }), /receipt/u)
  branches.pop()
  settle.properties.settleReceipt = { type: 'string' }
  assert.throws(() => generate(JSON.stringify(source), { breg: true }), /receipt lookup must wrap the Action command/u)
})

test('availability requires the selected reference to be non-null and allows other references to be null', () => {
  const source = JSON.parse(readFileSync(new URL('../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8'))
  const request = source.components.schemas['action-update-contact-email-availability-input']
  const { contactId } = request.oneOf[0].properties.input.properties
  request.properties.input.properties.contactId = { ...contactId, type: ['string', 'null'] }
  request.properties.input.properties.alternateId = { ...contactId, type: ['string', 'null'] }
  request.properties.targetInput.enum.push('alternateId')
  request.oneOf.push({ properties: {
    targetInput: { const: 'alternateId' },
    input: { required: ['alternateId'], properties: { alternateId: contactId } },
  } })

  checkGeneratedTypes(JSON.stringify(source), `
declare const client: Client
client.available('update-contact-email', { contactId: 'contact' }, { targetInput: 'contactId' })
client.available('update-contact-email', { contactId: 'contact', alternateId: null }, { targetInput: 'contactId' })
client.available('update-contact-email', { contactId: null, alternateId: 'alternate' }, { targetInput: 'alternateId' })
// @ts-expect-error the selected reference cannot be null
client.available('update-contact-email', { contactId: null }, { targetInput: 'contactId' })
// @ts-expect-error selecting the alternate reference makes it non-null too
client.available('update-contact-email', { contactId: 'contact', alternateId: null }, { targetInput: 'alternateId' })
`)
})


test('register generation defaults to package imports and supports explicit local imports', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-imports-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
  const input = fileURLToPath(new URL('./fixtures/breg-list.openapi.json', import.meta.url))
  const manifest = readFileSync(join(root, 'package.json'), 'utf8')
  const { name } = JSON.parse(manifest) as { name: string }
  const installed = join(dir, 'node_modules', name)
  mkdirSync(installed, { recursive: true })
  writeFileSync(join(installed, 'package.json'), manifest)
  const output = join(dir, 'register.ts')
  const imports = (...flags: string[]) => {
    execFileSync(process.execPath, [join(root, 'generate.ts'), '--breg', ...flags, input, output])
    return new Set(readFileSync(output, 'utf8').split('\n').filter(line => line.startsWith('import '))
      .map(line => line.split(' from ')[1]))
  }
  assert.deepEqual(imports(), new Set([JSON.stringify(name + '/core'), JSON.stringify(name + '/schema')]))
  assert.deepEqual(imports('--local-imports'), new Set(['core.ts', 'schema.ts']
    .map(file => JSON.stringify(relative(dir, join(root, file))))))
})

test('names an operation without operationId from its method and path', () => {
  const source = { ...document({ type: 'string' }), paths: {
    '/v1/document-types/{type}': { post: { responses: success } },
  } }
  assert.match(generate(JSON.stringify(source)), /"postV1DocumentTypesByType": \{ input:/u)
})

test('marks explicitly public operations as anonymous', () => {
  const source = { ...endpoint({}), security: [] }
  assert.ok(generate(JSON.stringify(source)).includes(String.raw`\"anonymous\":true`))
})

test('generates a correlation key for an optional Idempotency-Key header', () => {
  const source = endpoint({
    parameters: [{ name: 'Idempotency-Key', in: 'header', schema: { type: 'string', maxLength: 128 } }],
  }, 'post')
  const output = generate(JSON.stringify(source))
  assert.ok(output.includes(String.raw`\"keyed\":true`))
  assert.doesNotMatch(output, /"Idempotency-Key"\?:/u)
})

test('treats Discovery exact resolution as a read despite its POST method', () => {
  const source = {
    ...document({ type: 'string' }), info: { title: 'Registry Discovery' },
    paths: { '/v1/evidence-types/resolve': { post: { responses: success } } },
  }
  assert.ok(generate(JSON.stringify(source)).includes(String.raw`\"mutating\":false`))
})

test('marks problem responses with a required traceparent for correlation', () => {
  const source = endpoint({ responses: { ...success, 400: {
    description: 'invalid request',
    headers: { Traceparent: { required: true, schema: { type: 'string' } } },
    content: { 'application/problem+json': { schema: { type: 'object' } } },
  } } })
  assert.ok(generate(JSON.stringify(source)).includes(String.raw`\"tracedProblems\":[\"400\"]`))
})

test('generates and validates JSON Schema 2020-12 prefixItems tuples', async t => {
  const tuple = {
    type: 'array',
    prefixItems: [{ const: 'first' }, { type: 'integer' }],
    items: false,
    minItems: 2,
    maxItems: 2,
  }
  const source = endpoint({ responses: { 200: { description: 'ok', content: { 'application/json': { schema: tuple } } } } })
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-tuple-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
  const output = generate(JSON.stringify(source), {
    coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts'),
  })
  assert.match(output, /output: \(\["first", \(number\)\]\)/u)
  const file = join(dir, 'client.ts')
  writeFileSync(file, output)
  const { Client } = await import(file)
  const { Transport, RegistryError } = await import('../core.ts')
  let reply: unknown = ['first', 2]
  const client = new Client(new Transport({
    baseUrl: 'https://adapter.example', token: () => 'fixture',
    fetch: async () => Response.json(reply),
  }))
  assert.deepEqual((await client.call('example')).data, ['first', 2])
  for (const invalid of [['wrong', 2], ['first', 'two'], ['first', 2, 'extra'], ['first']]) {
    reply = invalid
    await assert.rejects(client.call('example'), (error: unknown) =>
      error instanceof RegistryError && error.kind === 'unexpected' && error.reason === 'schema')
  }
})

test('prepends a single relative server path prefix and refuses conflicting relative servers', () => {
  const relative = { ...endpoint({}), servers: [{ url: '/govstack/registries' }] }
  const relativeDefs = definitionsOf(generate(JSON.stringify(relative)))
  assert.equal(relativeDefs.example!.path, '/govstack/registries/v1/example')

  const absolute = { ...endpoint({}), servers: [{ url: 'https://adapter.example' }] }
  const absoluteDefs = definitionsOf(generate(JSON.stringify(absolute)))
  assert.equal(absoluteDefs.example!.path, '/v1/example')

  const conflicting = { ...endpoint({}), servers: [{ url: '/one' }, { url: '/two' }] }
  assert.throws(() => generate(JSON.stringify(conflicting)), /\/servers/u)

  const traversal = { ...endpoint({}), servers: [{ url: '/bad/../path' }] }
  assert.throws(() => generate(JSON.stringify(traversal)), /\/servers\/0\/url/u)
})

test('quotes Structured Field Idempotency-Key values and marks GovStack POST lookup and search as reads', async t => {
  const sfPattern = String.raw`^"(?:[\x20\x21\x23-\x5B\x5D-\x7E]|\\["\\]){1,200}"$`
  const source = {
    ...document({ type: 'string' }),
    servers: [{ url: '/govstack/registries' }],
    paths: {
      '/v1/collections/contacts/records': {
        post: {
          operationId: 'createContacts',
          parameters: [{ name: 'Idempotency-Key', in: 'header', required: true, schema: { type: 'string', minLength: 3, maxLength: 202, pattern: sfPattern } }],
          requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] } } } },
          responses: { 201: { description: 'created', content: { 'application/json': { schema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } } } } },
          'x-govstack-digital-registries-write': { capability: 'create' },
        },
      },
      '/v1/collections/contacts/lookup': {
        post: {
          operationId: 'lookupContacts',
          requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', properties: { selector: { const: 'by-id' } }, required: ['selector'] } } } },
          responses: success,
          'x-govstack-digital-registries': { capability: 'lookup' },
        },
      },
      '/v1/collections/contacts/search': {
        post: {
          operationId: 'searchContacts',
          requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', properties: { search: { const: 'by-unit' } }, required: ['search'] } } } },
          responses: success,
          'x-govstack-digital-registries': { capability: 'search' },
        },
      },
    },
  }
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-govstack-sf-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
  const output = generate(JSON.stringify(source), {
    coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts'),
  })
  const defs = definitionsOf(output)
  assert.equal(defs.createContacts!.keyed, true)
  assert.equal(defs.createContacts!.quotedIdempotencyKey, true)
  assert.equal(defs.createContacts!.mutating, true)
  assert.equal(defs.lookupContacts!.mutating, false)
  assert.equal(defs.searchContacts!.mutating, false)

  const file = join(dir, 'client.ts')
  writeFileSync(file, output)
  const { Client } = await import(file)
  const { Transport } = await import('../core.ts')
  const headersSeen: string[] = []
  const client = new Client(new Transport({
    baseUrl: 'https://adapter.example', token: () => 'fixture',
    fetch: async (url, init) => {
      assert.equal(new URL(String(url)).pathname, '/govstack/registries/v1/collections/contacts/records')
      headersSeen.push(new Headers(init?.headers).get('idempotency-key')!)
      return Response.json({ id: 'contact-1' }, { status: 201 })
    },
  }))
  const first = await client.call('createContacts', { body: { name: 'Ada' } })
  assert.match(first.idempotencyKey!, /^[a-f0-9-]{36}$/u)
  assert.equal(headersSeen[0], '"' + first.idempotencyKey + '"')
  const replay = await client.call('createContacts', { body: { name: 'Ada' }, idempotencyKey: first.idempotencyKey })
  assert.equal(headersSeen[1], headersSeen[0])
  assert.equal(replay.idempotencyKey, first.idempotencyKey)
  await client.call('createContacts', { body: { name: 'Ada' }, idempotencyKey: 'key "a\\b"' })
  assert.equal(headersSeen[2], String.raw`"key \"a\\b\""`)
  await assert.rejects(client.call('createContacts', { body: { name: 'Ada' }, idempotencyKey: 'bad\nkey' }), { name: 'TypeError' })
  await assert.rejects(client.call('createContacts', { body: { name: 'Ada' }, idempotencyKey: 'a'.repeat(201) }), { name: 'TypeError' })
})

function adapterProblem(status: number, body: object) {
  return new Transport({
    baseUrl: 'https://adapter.example', token: () => 'fixture',
    fetch: async () => Response.json(body, { status, headers: { 'content-type': 'application/problem+json' } }),
  })
}

const personPath = { recordId: 'person-1' }
const personBody = { data: { ...personPath, domainData: { org_unit: 'OU-1', tracked_entity_type: 'person' } } }
for (const [operation, input] of [
  ['adapter-effective-contract', {}],
  ['records-search.person', {}],
  ['records-get.person', { path: personPath }],
  ['records-create.person', { body: personBody }],
  ['records-update.person', { path: personPath, body: personBody }],
] as const) {
  test('Adapter ' + operation + ' recognizes only matching facade problems at 400 and 403', async () => {
    for (const status of [400, 403]) {
      const code = 'source.facade'
      const problem = { code, title: 'the facade request was not valid', status }
      const call = (reply: object) => new Adapter(adapterProblem(status, reply)).call(operation, input)
      const unexpected = { kind: 'unexpected', status, problem: undefined, code: undefined }
      await assert.rejects(call(problem), { kind: 'refused', status, code, problem })
      await assert.rejects(call({ code, status }), unexpected)
      await assert.rejects(call({ ...problem, status: status === 400 ? 403 : 400 }), unexpected)
    }
  })
}

for (const example of ['breg-govstack', 'dhis2-consultation', 'opencrvs-consultation', 'openspp-consultation']) {
  test(example + ' getCallerCapabilities recognizes GovStack bad-request and forbidden problems', async t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-govstack-')))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
    const source = readFileSync(new URL('../../../products/adapter/examples/' + example + '/generated/openapi.json', import.meta.url), 'utf8')
    const file = join(dir, example + '.ts')
    writeFileSync(file, generate(source, { coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts') }))
    const { Client } = await import(file)
    for (const [status, suffix, title] of [
      [400, 'bad-request', 'the request is not valid'],
      [403, 'forbidden', 'the caller may not make this request'],
    ] as const) {
      const type = 'https://govstack.global/problems/digital-registries/' + suffix
      const problem = { type, title, status, traceId: 'a'.repeat(32) }
      const call = (reply: object) => new Client(adapterProblem(status, reply)).call('getCallerCapabilities')
      const unexpected = { kind: 'unexpected', status, problem: undefined }
      await assert.rejects(call(problem), { kind: 'refused', status, problem })
      await assert.rejects(call({ type, title, status }), unexpected)
      await assert.rejects(call({ ...problem, status: status === 400 ? 403 : 400 }), unexpected)
    }
  })
}

test('generates typed, runnable clients for the authored GovStack Consultation and Write Adapter examples', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-govstack-examples-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
  const { Transport, RegistryError, allPages } = await import('../core.ts')

  const writeSource = readFileSync(new URL('../../../products/adapter/examples/breg-govstack/generated/openapi.json', import.meta.url), 'utf8')
  const writeCode = generate(writeSource, { coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts') })
  assert.ok(writeCode.includes('// Unconstrained JSON /paths/~1v1~1capabilities/get/responses/200/content/application~1json/schema/properties/operations/items'))
  const writeFile = join(dir, 'breg-govstack.ts')
  writeFileSync(writeFile, writeCode)
  const { Client: WriteClient } = await import(writeFile)
  const writeClient = new WriteClient(new Transport({
    baseUrl: 'https://adapter.example', token: () => 'fixture',
    fetch: async (url, init) => {
      const path = new URL(String(url)).pathname
      const headers = new Headers(init?.headers)
      if (init?.method === 'GET' && path === '/govstack/registries/v1/capabilities') {
        return Response.json({ collections: [] })
      }
      if (init?.method === 'POST' && path === '/govstack/registries/v1/collections/contacts/records') {
        assert.match(headers.get('idempotency-key') ?? '', /^"[a-f0-9-]{36}"$/u)
        return Response.json({ collectionId: 'contacts', recordId: 'contact-1', etag: '"v1"' }, { status: 201 })
      }
      if (init?.method === 'PATCH' && path === '/govstack/registries/v1/collections/contacts/records/contact-1') {
        assert.equal(headers.get('content-type'), 'application/merge-patch+json')
        if (headers.get('if-match') === '"stale"') {
          assert.equal(headers.get('idempotency-key'), '"update-2"')
          return Response.json({
            type: 'https://govstack.global/problems/digital-registries/precondition-failed',
            title: 'Precondition failed', status: 412, traceId: 'a'.repeat(32),
          }, { status: 412, headers: { 'content-type': 'application/problem+json' } })
        }
        assert.equal(headers.get('idempotency-key'), '"update-1"')
        assert.equal(headers.get('if-match'), '"v1"')
        return new Response(null, { status: 204, headers: { etag: '"v2"' } })
      }
      assert.fail('Unexpected GovStack Write route ' + init?.method + ' ' + path)
    },
  }))
  assert.deepEqual((await writeClient.call('getCallerCapabilities')).data.collections, [])
  const created = await writeClient.call('createContacts', { body: { data: { name: 'Ada', email: 'ada@example.org' } } })
  assert.equal(created.data.recordId, 'contact-1')
  const updated = await writeClient.call('updateContacts', {
    path: { recordId: 'contact-1' },
    headers: { 'If-Match': '"v1"' },
    body: { data: { note: null } },
    idempotencyKey: 'update-1',
  })
  assert.equal(updated.status, 204)
  assert.equal(updated.data, undefined)
  await assert.rejects(writeClient.call('updateContacts', {
    path: { recordId: 'contact-1' },
    headers: { 'If-Match': '"stale"' },
    body: { data: { name: 'Ada' } },
    idempotencyKey: 'update-2',
  }), (error: unknown) => error instanceof RegistryError && error.kind === 'refused' && error.reason === 'stale' && error.status === 412)

  const consultSource = readFileSync(new URL('../../../products/adapter/examples/dhis2-consultation/generated/openapi.json', import.meta.url), 'utf8')
  const consultCode = generate(consultSource, { coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts') })
  const consultFile = join(dir, 'dhis2-consultation.ts')
  writeFileSync(consultFile, consultCode)
  const { Client: ConsultClient } = await import(consultFile)
  let pageCount = 0
  const consultClient = new ConsultClient(new Transport({
    baseUrl: 'https://adapter.example', token: () => 'fixture',
    fetch: async url => {
      const address = new URL(String(url))
      assert.equal(address.pathname, '/govstack/registries/v1/collections/people/records')
      assert.equal(address.searchParams.get('pageSize'), '10')
      if (++pageCount === 1) {
        return Response.json({
          items: [{ recordId: 'p1', data: { source: { id: 'p1', type: 'person' }, registration: { organisationUnit: 'OU-1', createdAt: '2026-01-01', updatedAt: '2026-01-01' } } }],
          pageInfo: { nextCursor: 'c2' },
        })
      }
      assert.equal(address.searchParams.get('cursor'), 'c2')
      return Response.json({
        items: [{ recordId: 'p2', data: { source: { id: 'p2', type: 'person' }, registration: { organisationUnit: 'OU-1', createdAt: '2026-01-01', updatedAt: '2026-01-01' } } }],
        pageInfo: { nextCursor: null },
      })
    },
  }))
  const rows = await allPages(cursor => consultClient.listPeoplePage({ query: { pageSize: 10 } }, cursor))
  assert.deepEqual(rows.map((row: unknown) => (row as { recordId: string }).recordId), ['p1', 'p2'])

  // OpenCRVS consultation also compiles cleanly.
  const opencrvsSource = readFileSync(new URL('../../../products/adapter/examples/opencrvs-consultation/generated/openapi.json', import.meta.url), 'utf8')
  const opencrvsCode = generate(opencrvsSource, { coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts') })
  assert.match(opencrvsCode, /"lookupBirthRegistrations":/u)
})

test('classifies x-registry-adapter-readOnly POST as read and refuses invalid or keyed forms', () => {
  const readPost = endpoint({ 'x-registry-adapter-readOnly': true }, 'post')
  const readDefs = definitionsOf(generate(JSON.stringify(readPost)))
  assert.equal(readDefs.example!.keyed, false)
  assert.equal(readDefs.example!.mutating, false)

  const writePost = endpoint({ 'x-registry-adapter-readOnly': false }, 'post')
  const writeDefs = definitionsOf(generate(JSON.stringify(writePost)))
  assert.equal(writeDefs.example!.mutating, true)

  const nonBoolean = endpoint({ 'x-registry-adapter-readOnly': 'true' }, 'post')
  assert.throws(() => generate(JSON.stringify(nonBoolean)), /\/paths\/~1v1~1example\/post\/x-registry-adapter-readOnly/u)

  const nonPost = endpoint({ 'x-registry-adapter-readOnly': true }, 'put')
  assert.throws(() => generate(JSON.stringify(nonPost)), /\/paths\/~1v1~1example\/put\/x-registry-adapter-readOnly/u)

  const keyedRead = endpoint({ 'x-registry-adapter-readOnly': true, parameters: [keyHeader] }, 'post')
  assert.throws(() => generate(JSON.stringify(keyedRead)), /keyed read is not a listed receipt lookup/u)
})

test('BReg statistics continuation keeps the profile and effective limit', async t => {
  const path = '/v1/statistics/enrolments/releases'
  const operationId = 'statistics.enrolments.list-releases'
  const page = {
    type: 'object',
    required: ['items', 'pageInfo'],
    properties: {
      items: { type: 'array', items: { type: 'string' } },
      pageInfo: {
        type: 'object',
        required: ['hasMore', 'nextCursor'],
        properties: { hasMore: { type: 'boolean' }, nextCursor: { type: ['string', 'null'] } },
      },
    },
  }
  const source = {
    ...document({ type: 'string' }),
    paths: { [path]: { get: {
      operationId,
      parameters: [
        { in: 'query', name: 'accessProfile', schema: { type: 'string' } },
        { in: 'query', name: 'limit', schema: { type: 'integer', minimum: 1, maximum: 100, default: 50 } },
        { in: 'query', name: 'cursor', schema: { type: 'string' } },
      ],
      responses: { 200: { description: 'Release headers', content: { 'application/json': { schema: page } } } },
    } } },
  }
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-statistics-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
  const file = join(dir, 'client.ts')
  writeFileSync(file, generate(JSON.stringify(source), {
    breg: true, coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts'),
  }))
  const { Client } = await import(file)
  const { Transport, allPages } = await import('../core.ts')
  const urls: URL[] = []
  const client = new Client(new Transport({
    baseUrl: 'https://registry.example/tenant', token: () => 'fixture',
    fetch: async url => {
      urls.push(new URL(String(url)))
      const hasMore = urls.length === 1
      return Response.json({ items: ['release'], pageInfo: { hasMore, nextCursor: hasMore ? 'opaque+/=' : null } })
    },
  }))
  await allPages(cursor => client.statistics_enrolments_list_releasesPage({
    query: { limit: 7, accessProfile: 'reader' },
  }, cursor))
  assert.deepEqual(urls.map(url => url.pathname), ['/tenant' + path, '/tenant' + path])
  assert.deepEqual(urls.map(url => Object.fromEntries(url.searchParams)), [
    { limit: '7', accessProfile: 'reader' },
    { limit: '7', accessProfile: 'reader', cursor: 'opaque+/=' },
  ])
  assert.match(urls[1]!.search, /cursor=opaque%2B%2F%3D/u)
})

test('BReg ingestion continuations keep the selection and requested limit', async t => {
  const path = '/v1/records/enrolments/ingestion-runs'
  const page = {
    type: 'object',
    required: ['runs', 'hasMore', 'nextCursor'],
    properties: {
      runs: { type: 'array', items: { type: 'string' } },
      hasMore: { type: 'boolean' },
      nextCursor: { type: ['string', 'null'], format: 'uuid' },
    },
  }
  const source = {
    ...document({ type: 'string' }),
    paths: { [path]: { get: {
      operationId: 'enrolments.ingestion.listRuns',
      'x-registry-operation': 'ingestionListRuns',
      parameters: [
        { in: 'query', name: 'accessProfile', schema: { type: 'string' } },
        { in: 'query', name: 'limit', schema: { type: 'integer', minimum: 1 } },
        { in: 'query', name: 'cursor', schema: { type: 'string', format: 'uuid' } },
        { in: 'query', name: 'status', schema: { type: 'string', enum: ['open', 'complete', 'cancelled', 'blocked'] } },
        { in: 'query', name: 'inputDigest', schema: { type: 'string', pattern: '^[0-9a-f]{64}$' } },
      ],
      responses: { 200: { description: 'Ingestion runs', content: { 'application/json': { schema: page } } } },
    } } },
  }
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-ingestion-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
  const file = join(dir, 'client.ts')
  writeFileSync(file, generate(JSON.stringify(source), {
    breg: true, coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts'),
  }))
  const { Client } = await import(file)
  const { Transport, allPages } = await import('../core.ts')
  const urls: URL[] = []
  const nextCursor = '00000000-0000-4000-8000-000000000001'
  const client = new Client(new Transport({
    baseUrl: 'https://registry.example/tenant', token: () => 'fixture',
    fetch: async url => {
      urls.push(new URL(String(url)))
      const hasMore = urls.length === 1
      return Response.json({ runs: [hasMore ? 'first' : 'second'], hasMore, nextCursor: hasMore ? nextCursor : null })
    },
  }))
  const inputDigest = 'a'.repeat(64)
  const options = { query: { accessProfile: 'operator', status: 'complete', inputDigest, limit: 7 } }
  const runs = await allPages(cursor => client.enrolments_ingestion_listRunsPage(options, cursor))
  assert.deepEqual(runs, ['first', 'second'])
  assert.deepEqual(urls.map(url => url.pathname), ['/tenant' + path, '/tenant' + path])
  const query = { ...options.query, limit: '7' }
  assert.deepEqual(urls.map(url => Object.fromEntries(url.searchParams)), [
    query, { ...query, cursor: nextCursor },
  ])
})

for (const status of ['200', '401', '403', 'default']) {
  test('refuses the empty refusal marker on ' + status, () => {
    const input = endpoint({ responses: {
      ...success,
      [status]: { description: 'invalid marker', 'x-registry-empty-answer': true },
    } })
    assert.throws(() => generate(JSON.stringify(input)), /x-registry-empty-answer.*404.*410/u)
  })
}

test('BReg permits open Patch values only on effective operation branches', async t => {
  const operation = (op: string, value: boolean | undefined, path: string) => ({
    type: 'object',
    additionalProperties: false,
    required: ['op', 'path', ...(value === undefined ? [] : ['value'])],
    properties: {
      op: { const: op },
      path: { type: 'string', enum: [path] },
      ...(value === undefined ? {} : { value }),
    },
  })
  const patch = {
    type: 'array',
    minItems: 1,
    maxItems: 128,
    items: { oneOf: [
      operation('add', true, '/data/editable'),
      operation('replace', true, '/data/editable'),
      operation('remove', undefined, '/data/editable'),
      operation('test', true, '/data/readable'),
    ] },
  }
  const item = (name: string) => ({
    type: 'object',
    required: ['operation', 'patch'],
    properties: { operation: { const: name }, patch },
  })
  const request = (id: string, media: string, schema: object) => ({
    operationId: id,
    requestBody: { required: true, content: { [media]: { schema } } },
    responses: { 200: { description: 'Accepted' } },
  })
  const direct = (schema: object) => ({ patch: request('patchRecord', 'application/json-patch+json', schema) })
  const group = (id: string, items: object[]) => ({ post: request(id, 'application/json', {
    type: 'object',
    required: ['items'],
    properties: { items: { type: 'array', items: { oneOf: items } } },
  }) })
  const directPath = '/v1/records/enrolments/{record_id}'
  const batchPath = '/v1/records/enrolments:batch'
  const chunkPath = '/v1/records/enrolments/ingestion-runs/{run_id}/chunks'
  const create = {
    type: 'object',
    required: ['operation', 'data'],
    properties: { operation: { const: 'create' }, data: { type: 'string' } },
  }
  const settings = { breg: true }
  const source = {
    ...document({ type: 'string' }),
    paths: {
      [directPath]: direct(patch),
      [batchPath]: group('batchRecords', [create, item('patch')]),
      [chunkPath]: group('submitChunk', [item('patch')]),
    },
  }
  const output = generate(JSON.stringify(source), settings)
  assert.match(output, /"patchRecord": .*"value": JsonValue/u)
  assert.match(output, /"batchRecords": .*"value": JsonValue/u)
  assert.match(output, /"submitChunk": .*"value": JsonValue/u)

  const add = operation('add', true, '/data/editable')
  for (const [name, branch] of [
    ['optional op', { ...add, required: ['path', 'value'] }],
    ['optional path', { ...add, required: ['op', 'value'] }],
    ['untyped path', { ...add, properties: { ...add.properties, path: { enum: ['/data/editable'] } } }],
    ['missing path', { ...add, properties: { op: add.properties.op, value: true } }],
  ] as const) {
    await t.test('refuses open value with ' + name, () => {
      const schema = { ...patch, items: { oneOf: [branch] } }
      assert.throws(() => generate(JSON.stringify({
        ...source, paths: { [directPath]: direct(schema) },
      }), settings), /oneOf\/0\/properties\/value: unconstrained schema/u)
    })
  }
  for (const [path, id, items] of [
    [batchPath, 'batchRecords', [create]],
    [chunkPath, 'submitChunk', []],
  ] as const) {
    await t.test('refuses open value with optional operation in ' + id, () => {
      const optionalOperation = { ...item('patch'), required: ['patch'] }
      assert.throws(() => generate(JSON.stringify({
        ...source, paths: { [path]: group(id, [...items, optionalOperation]) },
      }), settings), /properties\/patch\/items\/oneOf\/0\/properties\/value: unconstrained schema/u)
    })
  }

  const remove = { ...patch, items: { oneOf: [operation('remove', true, '/data/editable')] } }
  assert.throws(() => generate(JSON.stringify({
    ...source, paths: { [directPath]: direct(remove) },
  }), settings), /oneOf\/0\/properties\/value: unconstrained schema/u)
  assert.throws(() => generate(JSON.stringify({
    ...source, paths: { [chunkPath]: group('submitChunk', [item('create')]) },
  }), settings), /oneOf\/0\/properties\/value: unconstrained schema/u)
  assert.throws(() => generate(JSON.stringify({
    ...source, paths: { [batchPath]: group('batchRecords', [{ ...create, properties: {
      ...create.properties, data: true,
    } }]) },
  }), settings), /oneOf\/0\/properties\/data: unconstrained schema/u)
})

test('BReg canonical as-of continuations omit first-page query options', async (t) => {
  const path = '/v1/records/enrolments:as-of'
  const operationId = 'records.enrolments.asOf'
  const source = {
    ...document({ type: 'string' }),
    paths: { [path]: { get: {
      operationId,
      'x-registry-queryKind': 'as-of',
      parameters: [
        { in: 'query', name: 'accessProfile', schema: { type: 'string' } },
        { in: 'query', name: 'asOf', required: false, schema: { type: 'string', format: 'date' } },
        { in: 'query', name: 'limit', schema: { type: 'integer', minimum: 1 } },
        { in: 'query', name: 'cursor', schema: { type: 'string' } },
      ],
      responses: {
        200: { description: 'As-of page', content: { 'application/json': { schema: {
          type: 'object',
          required: ['items', 'pageInfo'],
          properties: {
            items: { type: 'array', items: { type: 'string' } },
            pageInfo: { type: 'object', properties: { nextCursor: { type: ['string', 'null'] } } },
          },
        } } } },
      },
    } } },
  }
  const text = JSON.stringify(source)
  checkGeneratedTypes(text, `
declare const client: Client
client.call('records.enrolments.asOf', { query: { asOf: '2026-01-01', limit: 3 } })
client.call('records.enrolments.asOf', { query: { cursor: 'next', accessProfile: 'operator' } })
// @ts-expect-error a first page needs asOf
client.call('records.enrolments.asOf', { query: { limit: 3 } })
// @ts-expect-error an exclusive cursor carries asOf
client.call('records.enrolments.asOf', { query: { asOf: '2026-01-01', cursor: 'next' } })
// @ts-expect-error an exclusive cursor carries the original page size
client.call('records.enrolments.asOf', { query: { cursor: 'next', limit: 3 } })
`)

  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-as-of-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
  const file = join(dir, 'client.ts')
  writeFileSync(file, generate(text, {
    breg: true, coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts'),
  }))
  const { Client } = await import(file)
  const { Transport, allPages } = await import('../core.ts')
  const seen: URL[] = []
  const client = new Client(new Transport({
    baseUrl: 'https://registry.example', token: () => 'fixture',
    fetch: async url => {
      seen.push(new URL(String(url)))
      return seen.length === 1
        ? Response.json({ items: ['first'], pageInfo: { nextCursor: 'opaque+/=' } })
        : Response.json({ items: ['second'], pageInfo: { nextCursor: null } })
    },
  }))
  const query = { accessProfile: 'operator', asOf: '2026-01-01', limit: 3 }
  assert.deepEqual(await allPages(cursor => client.records_enrolments_asOfPage({ query }, cursor)), ['first', 'second'])
  assert.deepEqual(seen.map(url => [url.pathname, Object.fromEntries(url.searchParams)]), [
    [path, { ...query, limit: '3' }],
    [path, { accessProfile: 'operator', cursor: 'opaque+/=' }],
  ])
})

const bearerSchemes = { bearerAuth: { type: 'http', scheme: 'bearer' } }
const bearerSecurity = [{ bearerAuth: [] }]
const escapePointerSegment = (segment: string) => segment.replaceAll('~', '~0').replaceAll('/', '~1')
const escapeRegExp = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')
const bregDocument = (paths: Record<string, object>) => ({
  openapi: '3.1.0', info: { title: 'fixture' },
  components: { schemas: { Thing: { type: 'string' } }, securitySchemes: bearerSchemes },
  paths,
})
const jsonResponse = (schema: object, media = 'application/json') =>
  ({ 200: { description: 'ok', content: { [media]: { schema } } } })
const statusSchema = (status?: string) => ({
  type: 'object', additionalProperties: false, required: ['status'],
  properties: { status: status ? { const: status } : { type: 'string' } },
})
const optionalProfile = { in: 'query', name: 'accessProfile', required: false, schema: { type: 'string' } }
const recordTypeIdParam = { in: 'path', name: 'record_type_id', required: true, schema: { type: 'string' } }
const gisCollectionParam = { in: 'path', name: 'collection', required: true, schema: { type: 'string' } }
const objectSchema = statusSchema()
const notReadyProblem = {
  description: 'Runtime is not ready.',
  content: { 'application/problem+json': { schema: {
    type: 'object', additionalProperties: false, required: ['status', 'code'],
    properties: { status: { const: 503 }, code: { enum: ['runtime.not-ready'] } },
  } } },
}

const bregMetadataRoutes = [
  ['/openapi.json', 'getOpenApiDocument', [optionalProfile], false],
  ['/v1/registry', 'getRegistryMetadata', [optionalProfile], false],
  ['/v1/schemas/{record_type_id}', 'getRecordTypeSchema', [recordTypeIdParam, optionalProfile], true],
] as const

const bregProbeRoutes = [
  ['/health', 'get', 'getHealth', jsonResponse(statusSchema('alive')), false, false],
  ['/health', 'head', 'headHealth', { 200: { description: 'Process is alive. The response body is empty.' } }, true, false],
  ['/ready', 'get', 'getReady', { ...jsonResponse(statusSchema('ready')), 503: notReadyProblem }, false, true],
  ['/ready', 'head', 'headReady', {
    200: { description: 'Runtime is ready. The response body is empty.' },
    503: { description: 'Runtime is not ready. The response body is empty.' },
  }, true, false],
] as const

const bregGisRoutes = [
  ['/v1/gis', 'getGisLanding', [], jsonResponse(objectSchema)],
  ['/v1/gis/api', 'getGisServiceDescription', [], jsonResponse(objectSchema, 'application/vnd.oai.openapi+json;version=3.0')],
  ['/v1/gis/conformance', 'getGisConformance', [], jsonResponse(objectSchema)],
  ['/v1/gis/collections', 'listGisCollections', [], jsonResponse(objectSchema)],
  ['/v1/gis/collections/{collection}', 'getGisCollection', [gisCollectionParam], jsonResponse(objectSchema)],
  ['/v1/gis/collections/{collection}/items', 'listGisCollectionItems', [gisCollectionParam], jsonResponse(objectSchema, 'application/geo+json')],
] as const

const facilityListItem = {
  get: { operationId: 'records.facility.list', 'x-registry-recordType': 'facility', security: bearerSecurity, responses: jsonResponse(objectSchema) },
}

function mergePathOperations(entries: ReadonlyArray<readonly [string, string, object]>): Record<string, Record<string, object>> {
  const paths: Record<string, Record<string, object>> = {}
  for (const [path, method, operation] of entries) {
    paths[path] ??= {}
    paths[path]![method] = operation
  }
  return paths
}

test('BReg generates read-only bearer-protected metadata calls', async t => {
  for (const [path, operationId, parameters, requiresPath] of bregMetadataRoutes) {
    await t.test('GET ' + path + ' (' + operationId + ')', () => {
      const source = bregDocument({ [path]: { get: {
        operationId, security: bearerSecurity, parameters, responses: jsonResponse(objectSchema),
      } } })
      const output = generate(JSON.stringify(source), { breg: true })
      const definitions = definitionsOf(output)
      assert.deepEqual(Object.keys(definitions), [operationId])
      const definition = definitions[operationId]!
      assert.equal(definition.method, 'GET')
      assert.equal(definition.path, path)
      assert.equal(definition.mutating, false)
      assert.equal(definition.keyed, false)
      assert.equal(definition.anonymous, undefined)
      assert.equal(definition.signed, undefined)
      assert.equal(definition.accessProfileParameter, true)
      assert.equal(definition.accessProfileRequired, undefined)
      assert.match(output, new RegExp('"' + operationId + '": \\{ input: .*"accessProfile"\\?: \\(string\\).*; required: ' + String(requiresPath) + ';', 'u'))
      if (requiresPath) {
        assert.match(output, new RegExp('"' + operationId + '": \\{ input: .*"record_type_id": \\(string\\)', 'u'))
      }
    })
  }
  await t.test('narrows typed accessProfile when declared on a metadata GET', () => {
    const source = bregDocument({ '/v1/registry': { get: {
      operationId: 'getRegistryMetadata', security: bearerSecurity,
      'x-registry-accessProfiles': ['reader', 'editor'],
      parameters: [optionalProfile], responses: jsonResponse(objectSchema),
    } } })
    const output = generate(JSON.stringify(source), { breg: true })
    assert.match(output, /"getRegistryMetadata": \{ input: .*"accessProfile"\?: "reader" \| "editor"/u)
    assert.match(output, /^export const profiles = \["editor","reader"\] as const$/mu)
  })
})

test('BReg marks explicitly public operational probes anonymous, read-only, and empty for HEAD', async t => {
  for (const [path, method, operationId, responses, emptySuccess, readyProblem] of bregProbeRoutes) {
    await t.test(method.toUpperCase() + ' ' + path + ' (' + operationId + ')', () => {
      const source = bregDocument({ [path]: { [method]: { operationId, security: [], responses } } })
      const output = generate(JSON.stringify(source), { breg: true })
      const definitions = definitionsOf(output)
      assert.deepEqual(Object.keys(definitions), [operationId])
      const definition = definitions[operationId]!
      assert.equal(definition.method, method.toUpperCase())
      assert.equal(definition.path, path)
      assert.equal(definition.anonymous, true)
      assert.equal(definition.mutating, false)
      assert.equal(definition.keyed, false)
      if (emptySuccess) {
        assert.deepEqual(definition.responses, { 200: [{ mode: 'empty' }] })
        assert.equal(definition.problems, undefined)
        assert.match(output, new RegExp('"' + operationId + '": \\{ input: [^;]+; required: false; output: undefined \\}', 'u'))
      } else {
        const variants = (definition.responses as Record<string, Array<{ mode?: string }>>)['200']
        assert.equal(variants?.[0]?.mode, 'json')
        if (readyProblem) {
          assert.equal((definition.problems as Record<string, string> | undefined)?.['503'],
            '/paths/~1ready/get/responses/503/content/application~1problem+json/schema')
        }
      }
    })
  }
  await t.test('refuses non-empty response content on HEAD probes', () => {
    const source = bregDocument({ '/health': { head: { operationId: 'headHealth', security: [], responses: jsonResponse(objectSchema) } } })
    assert.throws(() => generate(JSON.stringify(source), { breg: true }), /\/paths\/~1health\/head\/responses\/200\/content/u)
  })
})

test('BReg omits the six QGIS adapter GET routes while generating native routes', async t => {
  for (const [path, operationId, parameters, responses] of bregGisRoutes) {
    await t.test('omits GET ' + path + ' (' + operationId + ')', () => {
      const source = bregDocument({
        '/v1/records/facilities': facilityListItem,
        [path]: { get: { operationId, security: bearerSecurity, parameters, responses } },
      })
      const output = generate(JSON.stringify(source), { breg: true })
      const definitions = definitionsOf(output)
      assert.deepEqual(Object.keys(definitions), ['records.facility.list'])
      assert.equal(Object.hasOwn(definitions, operationId), false)
      assert.doesNotMatch(output, new RegExp('^  "' + operationId + '":', 'mu'))
    })
  }

  await t.test('full BReg document with probes, metadata, records, and all six QGIS GET routes', () => {
    const source = bregDocument({
      ...mergePathOperations([
        ...bregProbeRoutes.map(([path, method, operationId, responses]) => [path, method, { operationId, security: [], responses }] as const),
        ...bregMetadataRoutes.map(([path, operationId, parameters]) =>
          [path, 'get', { operationId, security: bearerSecurity, parameters, responses: jsonResponse(objectSchema) }] as const),
        ...bregGisRoutes.map(([path, operationId, parameters, responses]) =>
          [path, 'get', { operationId, security: bearerSecurity, parameters, responses }] as const),
      ]),
      '/v1/records/facilities': facilityListItem,
    })
    const output = generate(JSON.stringify(source), { breg: true })
    const definitions = definitionsOf(output)
    assert.deepEqual(Object.keys(definitions).sort(), [
      'getHealth', 'getOpenApiDocument', 'getReady', 'getRecordTypeSchema',
      'getRegistryMetadata', 'headHealth', 'headReady', 'records.facility.list',
    ])
    for (const [, id] of bregGisRoutes) {
      assert.equal(Object.hasOwn(definitions, id), false, id)
      assert.doesNotMatch(output, new RegExp('^  "' + id + '":', 'mu'), id)
    }
    for (const definition of Object.values(definitions)) {
      assert.equal(String(definition.path).startsWith('/v1/gis'), false, String(definition.path))
    }
    for (const id of ['getHealth', 'headHealth', 'getReady', 'headReady']) {
      assert.equal(definitions[id]!.anonymous, true, id)
      assert.equal(definitions[id]!.mutating, false, id)
    }
    for (const id of ['getOpenApiDocument', 'getRegistryMetadata', 'getRecordTypeSchema', 'records.facility.list']) {
      assert.equal(definitions[id]!.anonymous, undefined, id)
      assert.equal(definitions[id]!.mutating, false, id)
    }
  })
})

test('BReg refuses near-miss paths and wrong methods on probe, metadata, and GIS routes', async t => {
  const nearMissPaths = [
    '/healthz', '/health/live', '/readyz', '/ready/check', '/v1/health', '/v1/ready',
    '/openapi.yaml', '/openapi.json/extra', '/v1/openapi.json', '/v1/registry/extra', '/v1/registries',
    '/v1/schemas', '/v1/schemas/{other_id}', '/v1/schemas/{record_type_id}/extra',
    '/v1/gis/unknown', '/v1/gis/api/v3', '/v1/gis/conformance/extra', '/v1/gis/collections/{other}',
    '/v1/gis/collections/{collection}/items/{item_id}', '/v1/gis/collections/{collection}/queryables', '/v1/gis-extra',
  ] as const
  for (const path of nearMissPaths) {
    await t.test('refuses near-miss path ' + path, () => {
      const source = bregDocument({ [path]: { get: { operationId: 'nearMiss', security: bearerSecurity, responses: success } } })
      const pointer = escapeRegExp('/paths/' + escapePointerSegment(path))
      assert.throws(() => generate(JSON.stringify(source), { breg: true }), new RegExp(pointer + ': outside BReg route scheme', 'u'))
    })
  }

  const wrongMethods = [
    ['/health', 'post'], ['/health', 'delete'], ['/ready', 'post'], ['/ready', 'put'],
    ['/openapi.json', 'head'], ['/openapi.json', 'post'], ['/v1/registry', 'head'], ['/v1/registry', 'post'],
    ['/v1/schemas/{record_type_id}', 'head'], ['/v1/schemas/{record_type_id}', 'put'],
    ['/v1/gis', 'post'], ['/v1/gis', 'head'], ['/v1/gis/api', 'post'], ['/v1/gis/conformance', 'delete'],
    ['/v1/gis/collections', 'post'], ['/v1/gis/collections/{collection}', 'patch'], ['/v1/gis/collections/{collection}/items', 'post'],
  ] as const
  for (const [path, method] of wrongMethods) {
    await t.test('refuses ' + method.toUpperCase() + ' ' + path, () => {
      const source = bregDocument({ [path]: { [method]: { operationId: 'wrongMethod', security: bearerSecurity, responses: success } } })
      const pointer = escapeRegExp('/paths/' + escapePointerSegment(path))
      assert.throws(() => generate(JSON.stringify(source), { breg: true }), new RegExp(pointer + '(?:/' + method + ')?:', 'u'))
    })
  }

  const mixedMethods = [
    ['/v1/gis', 'getGisLanding', 'post', 'excluded GIS GET'],
    ['/health', 'getHealth', 'post', 'probe GET'],
    ['/openapi.json', 'getOpenApiDocument', 'post', 'metadata GET'],
    ['/v1/registry', 'getRegistryMetadata', 'head', 'metadata GET'],
    ['/v1/schemas/{record_type_id}', 'getRecordTypeSchema', 'put', 'metadata GET'],
  ] as const
  for (const [path, validId, badMethod, label] of mixedMethods) {
    await t.test('refuses ' + badMethod.toUpperCase() + ' beside ' + label + ' on ' + path, () => {
      const source = bregDocument({ [path]: {
        get: { operationId: validId, security: path === '/health' ? [] : bearerSecurity, responses: jsonResponse(objectSchema) },
        [badMethod]: { operationId: 'forbiddenOp', security: bearerSecurity, responses: success },
      } })
      const pointer = escapeRegExp('/paths/' + escapePointerSegment(path) + '/' + badMethod)
      assert.throws(() => generate(JSON.stringify(source), { breg: true }), new RegExp(pointer + ':', 'u'))
    })
  }
})

test('BReg explicit public security and GIS exclusion do not change other products or unannotated BReg routes', () => {
  const otherProductProbe = { ...document({ type: 'string' }), paths: { '/health': { get: { operationId: 'getHealth', security: [], responses: success } } } }
  assert.equal(definitionsOf(generate(JSON.stringify(otherProductProbe))).getHealth!.anonymous, undefined)

  const otherProductGis = { ...document({ type: 'string' }), paths: { '/v1/gis': { get: { operationId: 'getGisLanding', responses: success } } } }
  assert.equal(definitionsOf(generate(JSON.stringify(otherProductGis))).getGisLanding!.path, '/v1/gis')

  for (const [label, path, operationId, security] of [
    ['unannotated record', '/v1/records/entries', 'records.entry.list', undefined],
    ['public non-probe without root default', '/v1/records/entries', 'records.entry.list', []],
    ['unannotated probe', '/health', 'getHealth', undefined],
    ['bearer probe', '/health', 'getHealth', bearerSecurity],
  ] as const) {
    const operation = { operationId, responses: success, ...(security !== undefined ? { security } : {}) }
    const defs = definitionsOf(generate(JSON.stringify(bregDocument({ [path]: { get: operation } })), { breg: true }))
    assert.equal(defs[operationId]!.anonymous, undefined, label)
  }
})

test('BReg omits actor-statement and run headers while keeping party optional', () => {
  const header = (name: string, required: boolean, schema: object = { type: 'string' }, extra?: object) =>
    ({ in: 'header', name, required, schema, ...extra })
  const party = (required: boolean, name = 'Registry-Acting-For') => header(name, required, { type: 'string', format: 'uuid' })
  const actor = (required: boolean, name = 'Registry-Acting-For-Actor') =>
    header(name, required, { type: 'string', minLength: 1, maxLength: 512, pattern: '^[\\x21-\\x7E]+$' })
  const runToken = { type: 'string', minLength: 1, maxLength: 128, pattern: '^[A-Za-z0-9_-]+$' }
  const run = ([id, step, attempt]: readonly [string, string, string] = ['Registry-Run-Id', 'Registry-Run-Step', 'Registry-Run-Attempt']) => [
    header(id, false, runToken), header(step, false, runToken), header(attempt, false, { type: 'integer', minimum: 1, maximum: 4294967295 }),
  ]
  type Op = [path: string, method: string, operationId: string, parameters: object[], extra?: object]
  const fixture = (...ops: Op[]) => JSON.stringify({
    ...document({ type: 'string' }),
    paths: Object.fromEntries(ops.map(([path, method, operationId, parameters, extra]) => [
      path, { [method]: { operationId, ...extra, parameters, responses: success } },
    ])),
  })
  const batch = (parameters: object[], extra?: object): Op =>
    ['/v1/records/entries:get', 'post', 'records.entry.get.many', parameters, { 'x-registry-operation': 'get_many', ...extra }]
  const operationsBlock = (output: string) => {
    const start = output.indexOf('export interface Operations {')
    assert.notEqual(start, -1)
    return output.slice(start, output.indexOf('\n}', start) + 2)
  }
  const operationLine = (output: string, id: string) =>
    operationsBlock(output).split('\n').find(entry => entry.startsWith(`  "${id}": `)) ?? assert.fail(id)
  const omitted = /registry-acting-for-actor|registry-run-id|registry-run-step|registry-run-attempt/iu

  const baseline = fixture(batch([party(false)]), ['/v1/records/entries', 'get', 'records.entry.list', [party(false)]])
  const statement = fixture(
    batch([party(true), actor(true), ...run()]),
    ['/v1/records/entries', 'get', 'records.entry.list', [party(false), actor(false), ...run()]],
  )
  const statementOutput = generate(statement, { breg: true })
  assert.equal(operationsBlock(statementOutput), operationsBlock(generate(baseline, { breg: true })))
  assert.doesNotMatch(statementOutput, omitted)

  checkGeneratedTypes(statement, `
declare const client: Client
client.call('records.entry.get.many')
client.call('records.entry.get.many', { headers: { 'Registry-Acting-For': '00000000-0000-4000-8000-000000000001' } })
client.call('records.entry.list')
client.call('records.entry.list', { headers: { 'Registry-Acting-For': '00000000-0000-4000-8000-000000000001' } })
// @ts-expect-error actor statement header is omitted in BReg
client.call('records.entry.get.many', { headers: { 'Registry-Acting-For-Actor': 'actor-1' } })
// @ts-expect-error run id header is omitted in BReg
client.call('records.entry.get.many', { headers: { 'Registry-Run-Id': 'run-1' } })
// @ts-expect-error run step header is omitted in BReg
client.call('records.entry.list', { headers: { 'Registry-Run-Step': 'step-1' } })
// @ts-expect-error run attempt header is omitted in BReg
client.call('records.entry.list', { headers: { 'Registry-Run-Attempt': 1 } })
`)

  // Case-insensitive omission and optional party in auto-detected BReg, preserving other headers.
  const autoOutput = generate(fixture(
    ['/v1/records/entries/{record_id}', 'patch', 'records.entry.patch', [
      { in: 'path', name: 'record_id', required: true, schema: { type: 'string', format: 'uuid' } },
      header('If-Match', true), header('If-None-Match', false),
      party(true, 'registry-acting-for'), actor(true, 'REGISTRY-ACTING-FOR-ACTOR'),
      ...run(['registry-run-id', 'Registry-Run-Step', 'REGISTRY-RUN-ATTEMPT']),
    ], { 'x-registry-recordType': 'entry' }],
    batch([actor(true, 'registry-acting-for-actor'), ...run(['registry-run-id', 'registry-run-step', 'registry-run-attempt'])], { 'x-registry-recordType': 'entry' }),
  ))
  assert.doesNotMatch(autoOutput, omitted)
  for (const [id, includes, excludes] of [
    ['records.entry.patch', ['{ path: { "record_id": (string) } }', '{ headers: { "If-Match": (string); "If-None-Match"?: (string); "registry-acting-for"?: (string) } }', '; required: true;'], []],
    ['records.entry.get.many', ['; required: false;'], ['headers']],
  ] as const) {
    const line = operationLine(autoOutput, id)
    for (const part of includes) assert.ok(line.includes(part), `${id}: ${part}`)
    for (const part of excludes) assert.ok(!line.includes(part), `${id}: unexpected ${part}`)
  }

  // Schema and serialization validation on omitted headers remains intact.
  for (const [parameter, expected] of [
    [header('Registry-Acting-For-Actor', true, { mystery: true }), /parameters\/0\/schema\/mystery/u],
    [header('Registry-Run-Id', false, { type: 'string', pattern: '\\q' }), /parameters\/0\/schema\/pattern/u],
    [header('Registry-Run-Step', false, { type: 'string' }, { style: 'form' }), /unsupported parameter serialization/u],
  ] as const) assert.throws(() => generate(fixture(batch([parameter])), { breg: true }), expected)

  // Non-BReg contracts keep all five headers and required state untouched.
  const nonBregLine = operationLine(generate(JSON.stringify(endpoint({ parameters: [party(true), actor(true), ...run()] }))), 'example')
  assert.ok(nonBregLine.includes('{ headers: { "Registry-Acting-For": (string); "Registry-Acting-For-Actor": (string); "Registry-Run-Id"?: (string); "Registry-Run-Step"?: (string); "Registry-Run-Attempt"?: (number) } }'))
  assert.ok(nonBregLine.includes('; required: true;'))
})
