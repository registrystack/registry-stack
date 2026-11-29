import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { generate, checkOutput } from '../generate.ts'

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
  const messaging = (paths: object) => ({ ...document({ type: 'string' }), info: { title: 'Registry Messaging API' }, paths })
  const renamed = definitionsOf(generate(JSON.stringify(messaging({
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
  assert.throws(() => generate(JSON.stringify(messaging({
    '/v1/messages': { post: { ...receipt, operationId: 'submitMessage' } },
  }))), /listed receipt lookup post \/v1\/messages\/receipt is missing/u)
})

test('the committed clients require an original key for exactly the two receipt lookups', () => {
  const found: string[] = []
  for (const name of ['breg-facility', 'breg-minimal', 'casework', 'coordinator', 'documents', 'evidence', 'messaging', 'scheduling']) {
    const output = readFileSync(new URL('../generated/' + name + '.ts', import.meta.url), 'utf8')
    for (const [id, definition] of Object.entries(definitionsOf(output))) {
      if (definition.requiresExistingKey) found.push(name + ':' + id)
    }
  }
  assert.deepEqual(found.sort(), ['messaging:readMessageReceipt', 'scheduling:readAppointmentReceipt'])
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

  const entry = fileURLToPath(new URL('../generated/breg-minimal.ts', import.meta.url))
  const output = generate(JSON.stringify(source), {
    breg: true, coreImport: '../core.ts', schemaImport: '../schema.ts',
  }) + `
declare const client: Client
client.available('update-contact-email', { contactId: 'contact' }, { targetInput: 'contactId' })
client.available('update-contact-email', { contactId: 'contact', alternateId: null }, { targetInput: 'contactId' })
client.available('update-contact-email', { contactId: null, alternateId: 'alternate' }, { targetInput: 'alternateId' })
// @ts-expect-error the selected reference cannot be null
client.available('update-contact-email', { contactId: null }, { targetInput: 'contactId' })
// @ts-expect-error selecting the alternate reference makes it non-null too
client.available('update-contact-email', { contactId: 'contact', alternateId: null }, { targetInput: 'alternateId' })
`
  const options: ts.CompilerOptions = {
    strict: true, noEmit: true, skipLibCheck: true, types: [],
    target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.NodeNext, allowImportingTsExtensions: true,
  }
  const host = ts.createCompilerHost(options)
  const readFile = host.readFile
  host.readFile = path => path === entry ? output : readFile(path)
  const program = ts.createProgram([entry], options, host)
  assert.equal(ts.formatDiagnostics(ts.getPreEmitDiagnostics(program), host), '')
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
