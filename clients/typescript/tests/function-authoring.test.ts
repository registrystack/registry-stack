import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { createFunctionLanguageService, type FunctionBasis } from '../function-authoring.ts'
import { functionLibraries, generateFunctionDeclarations } from '../generate-function-declarations.ts'
import { packageVersion } from '../generator-package.ts'

const digest = (text: string) => createHash('sha256').update(text).digest('hex')
const service = 'directory/service.yaml'
const project = 'contacts/registry.yaml'
const entry = 'directory/functions/change/index.ts'
const helper = 'directory/functions/change/helper.js'
const action = 'update-contact-email'
const openapi = readFileSync(new URL('../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8')
const registry = readFileSync(new URL('../../../products/breg/examples/minimal/registry.yaml', import.meta.url), 'utf8')
const basis: FunctionBasis = {
  service, generatorVersion: packageVersion,
  serviceDigest: digest('functions:\n  change:\n    asCaller: [civil-records]\n'),
  dependencies: { [project]: digest(registry) },
}
const registers = { 'civil-records': { member: 'civilRecords', project, openapi } }
const functions = {
  change: { page: true, products: { 'civil-records': 'breg' } },
  lookup: { page: false, public: true, products: {}, serviceProducts: { 'civil-records': 'breg' } },
}
const binding = { basis, registers, functions }
const base = { service, module: null, container: null, product: 'breg', instance: 'civil-records', project }
const register = { ...base, kind: 'register', key: 'civil-records' }
const target = { ...base, kind: 'action', key: action }
const code = [
  '\uFEFFimport { defineFunction as bind } from "@registrystack/client/functions"',
  'import { update } from "./helper.js"',
  'export default bind("change", async (_request, ctx) => {',
  '  const { civilRecords: records } = ctx.asCaller',
  '  /* 🪴 */ await records.invoke("update-contact-email", {contactId: "x", email: "x@example.test"}, {preconditions: {contactId: {ifMatch: "y"}}})',
  '  return update(ctx)',
  '})',
].join('\r\n')
const js = [
  '/** @param {import("../../generated/server.js").FunctionContext<"change">} ctx */',
  'export async function update(ctx) {',
  '  const { civilRecords } = ctx.asCaller',
  '  await civilRecords.invoke("update-contact-email", {contactId: "x", email: "x@example.test"}, {preconditions: {contactId: {ifMatch: "y"}}})',
  '  return new Response()',
  '}',
  'throw new Error("helpers must never execute")',
].join('\n')
const files = { [entry]: code, [helper]: js }
const libraries = functionLibraries()
const declarations = generateFunctionDeclarations(binding)
const input = { files, libraries, declarations, expected: basis }

test('the packaged generator accepts checked inputs only and returns the same declaration bytes', () => {
  const generator = fileURLToPath(new URL('../dist/function-declarations-cli.js', import.meta.url))
  const run = (data: object, args: string[] = []) => spawnSync(process.execPath, [generator, ...args], {
    encoding: 'utf8', input: JSON.stringify(data), maxBuffer: 8 * 1024 * 1024,
  })
  const request = { version: 1, ...binding }
  const result = run(request)
  assert.equal(result.status, 0, result.stderr)
  assert.deepEqual(JSON.parse(result.stdout), declarations)
  for (const refused of [run(request, ['file']), run({ ...request, file: 'private' }),
    run({ ...request, products: ['../private'] }), run({ ...request, version: 2 })]) {
    assert.equal(refused.status, 1)
    assert.equal(refused.stderr, '')
    assert.deepEqual(JSON.parse(refused.stdout), { error: 'invalid-input' })
  }
})

test('only a bound Action overload offers an insertion in an empty string', async t => {
  const view = await createFunctionLanguageService(input)
  t.after(() => view.service.dispose())
  for (const [path, text] of Object.entries(files)) {
    const draft = text.replace(action, '')
    view.update(path, draft)
    const offset = draft.indexOf('""') + 1
    assert.deepEqual(view.actionsAt(path, offset).find(candidate => candidate.key === action), target)
    assert.deepEqual(view.actionsAt(path, offset + 1), [])
    const other = draft.replace(/\w+\.invoke\(""/u, '({invoke(id: string){}}).invoke(""')
    view.update(path, other)
    assert.deepEqual(view.actionsAt(path, other.indexOf('""') + 1), [])
  }
})

test('the preview emits declarations, named imports and declaration positions with no executable binding', () => {
  assert.equal(declarations.basis.generatorVersion, packageVersion)
  assert.deepEqual(declarations.basis, basis)
  assert.equal(declarations.imports.functions, '@registrystack/client/functions')
  assert.equal(declarations.imports.server, '../../generated/server.js')
  assert.equal(declarations.registers[0]?.openapiDigest, digest(openapi))
  assert.equal(declarations.registers[0]?.member, 'civilRecords')
  assert.equal(declarations.registers[0]?.instance, 'civil-records')
  assert.ok(Object.keys(declarations.files).every(path => path.endsWith('.d.ts')))
  assert.match(declarations.files['directory/generated/server.d.ts']!, /declare module "@registrystack\/client\/functions"/)
  assert.doesNotMatch(JSON.stringify(declarations.files), /installOutboundTracking|serveCall\(|socketFetch\(/)
  assert.equal(declarations.digest.length, 64)
})

test('typed TS and JS use the same generated register and action while the method keeps its TS definition', async t => {
  const view = await createFunctionLanguageService(input)
  t.after(() => view.service.dispose())
  for (const [path, source] of Object.entries(files)) {
    assert.deepEqual(view.service.getSemanticDiagnostics(path).map(d => d.code), [])
    const member = source.indexOf('civilRecords')
    const offset = source.indexOf(action)
    assert.deepEqual(view.resolve(path, member).target, register)
    const result = view.resolve(path, offset)
    assert.equal(result.coverage, 'complete')
    assert.deepEqual(result.target, target)
    assert.deepEqual(result.range, { start: offset, length: action.length })
    const method = source.indexOf('invoke')
    assert.equal(view.resolve(path, method).target, undefined)
    assert.equal(view.service.getDefinitionAtPosition(path, method)?.[0]?.fileName, 'directory/generated/service.civilRecords.d.ts')
    assert.ok(view.service.getQuickInfoAtPosition(path, method))
    assert.ok(view.service.getSignatureHelpItems(path, offset, undefined)?.items.length)
    assert.ok(view.service.getReferencesAtPosition(path, source.lastIndexOf('ctx'))?.length)
  }
})

test('completion follows caller bindings and a public function has service clients only', async t => {
  const path = 'directory/functions/lookup/index.ts'
  const source = 'import { defineFunction } from "../../generated/server.js"\nexport default defineFunction("lookup", (_, ctx) => { ctx.asService.\n })'
  const draft = code.replace('const { civilRecords: records } = ctx.asCaller', 'ctx.asCaller.')
  const view = await createFunctionLanguageService({ ...input, files: { [entry]: draft, [path]: source } })
  t.after(() => view.service.dispose())
  const complete = (file: string, offset: number) => view.service.getCompletionsAtPosition(file, offset, {})?.entries.map(e => e.name)
  assert.deepEqual(complete(entry, draft.indexOf('asCaller.') + 9), ['civilRecords'])
  assert.deepEqual(complete(path, source.indexOf('asService.') + 10), ['civilRecords'])
  assert.equal(complete(path, source.indexOf('ctx.asService') + 4)?.includes('asCaller'), false)
})

test('the checker excludes unrelated names and strings and marks dynamic and unresolved calls partial', async t => {
  const path = 'directory/functions/change/unrelated.ts'
  const unrelated = [
    'const civilRecords = { invoke(id: string) { return id } }',
    'civilRecords.invoke("update-contact-email")',
    'const note = "update-contact-email"',
  ].join('\n')
  const dynamic = code.replace('records.invoke("update-contact-email"', 'records.invoke(actionId')
  const view = await createFunctionLanguageService({ ...input, files: { ...files, [entry]: dynamic, [path]: unrelated } })
  t.after(() => view.service.dispose())
  for (const offset of [unrelated.indexOf('civilRecords'), unrelated.indexOf(action), unrelated.lastIndexOf(action)]) {
    assert.equal(view.resolve(path, offset).target, undefined)
    assert.equal(view.resolve(path, offset).coverage, 'complete')
  }
  assert.equal(view.resolve(entry, dynamic.indexOf('actionId')).coverage, 'partial')
  const missing = code.replace('@registrystack/client/functions', '../not-admitted.js')
  const broken = await createFunctionLanguageService({ ...input, files: { [entry]: missing } })
  t.after(() => broken.service.dispose())
  assert.ok(broken.service.getSemanticDiagnostics(entry).some(d => d.code === 2307))
  const result = broken.resolve(entry, missing.indexOf(action))
  assert.equal(result.coverage, 'partial')
  assert.equal(result.target, undefined)
})

test('a changed service, dependency, generator, or replaced declaration removes links and generated suggestions', async t => {
  const replaced = structuredClone(declarations)
  replaced.files['directory/generated/server.d.ts'] += '\n// replaced'
  for (const changed of [
    { expected: { ...basis, serviceDigest: digest('asCaller: []') } },
    { expected: { ...basis, dependencies: { [project]: digest(registry + '\n') } } },
    { expected: { ...basis, generatorVersion: '0.62.0' } },
    { expected: { ...basis, service: 'other/service.yaml' } },
    { declarations: replaced },
  ]) {
    const view = await createFunctionLanguageService({ ...input, ...changed })
    t.after(() => view.service.dispose())
    const answer = view.resolve(entry, code.indexOf(action))
    assert.equal(answer.coverage, 'stale')
    assert.equal(answer.target, undefined)
    assert.ok(!view.service.getProgram()?.getSourceFile('directory/generated/server.d.ts'))
  }
})

test('a regenerated unsaved binding drops its old client, a missing provider leaves local definitions', async t => {
  const expected = { ...basis, serviceDigest: digest('functions:\n  change:\n    asCaller: []\n') }
  const draft = generateFunctionDeclarations({ ...binding, basis: expected, functions: { change: { page: true, products: {} } } })
  const view = await createFunctionLanguageService({ ...input, declarations: draft, expected })
  t.after(() => view.service.dispose())
  assert.ok(view.service.getSemanticDiagnostics(entry).some(d => d.code === 2339))
  assert.equal(view.resolve(entry, code.indexOf(action)).target, undefined)
  const local = await createFunctionLanguageService({ files, libraries })
  t.after(() => local.service.dispose())
  assert.equal(local.resolve(entry, code.indexOf(action)).coverage, 'unavailable')
  assert.equal(local.service.getDefinitionAtPosition(entry, code.indexOf('update(ctx)'))?.[0]?.fileName, helper)
})

test('the local Node provider returns the same UTF-16 target with no source or unreviewed text', async () => {
  const provider = fileURLToPath(new URL('../function-provider.ts', import.meta.url))
  const offset = code.indexOf(action)
  const request = { version: 1, files, declarations, expected: basis, path: entry, offset }
  const run = (input: object) => spawnSync(process.execPath, [provider], { encoding: 'utf8', input: JSON.stringify(input) })
  const answer = run(request)
  assert.equal(answer.status, 0, answer.stderr)
  const view = await createFunctionLanguageService(input)
  assert.deepEqual(JSON.parse(answer.stdout), view.resolve(entry, offset))
  view.service.dispose()
  assert.doesNotMatch(answer.stdout + answer.stderr, /helpers must never execute|throw new Error|🪴/)
  for (const bad of [{ ...request, version: 2 }, { ...request, files: { '../private.ts': 'unreviewed text' } }]) {
    const refused = run(bad)
    assert.equal(refused.status, 1)
    assert.doesNotMatch(refused.stdout + refused.stderr, /private|unreviewed|helpers must never execute|TypeError/)
  }
})

test('the saved provider accepts a native cursor and rejects ambiguous or split UTF-16 locations', () => {
  const provider = fileURLToPath(new URL('../dist/function-provider.js', import.meta.url))
  const lines = code.slice(0, code.indexOf(action)).split('\r\n')
  const position = { file: entry, version: 0, line: lines.length - 1, character: lines.at(-1)!.length }
  const run = (cursor: object) => spawnSync(process.execPath, [provider], {
    encoding: 'utf8', input: JSON.stringify({ version: 1, files, declarations, expected: basis, ...cursor }),
  })
  const result = run({ position })
  assert.equal(result.status, 0, result.stderr)
  assert.deepEqual(JSON.parse(result.stdout).target, target)
  for (const invalid of [
    { position, path: entry, offset: 1 },
    { position: { ...position, version: 1 } },
    { position: { ...position, character: lines.at(-1)!.indexOf('🪴') + 1 } },
    { position: { ...position, line: 0, character: lines[0]!.length + 1 } },
    { path: entry, offset: code.indexOf('🪴') + 1 },
    { path: entry, offset: code.indexOf('\r\n') + 1 },
  ]) {
    const refused = run(invalid)
    assert.equal(refused.status, 1)
    assert.equal(refused.stderr, '')
    assert.deepEqual(JSON.parse(refused.stdout), { coverage: 'unavailable', reason: 'invalid-request' })
  }
})

test('a script edit refreshes the worker without rereading the host or indexing a shadow declaration', async t => {
  for (const operation of ['readFile', 'fileExists', 'readDirectory'] as const) {
    t.mock.method(ts.sys, operation, () => assert.fail('No filesystem fallback.'))
  }
  const original = { ...files }
  const pending = createFunctionLanguageService({ ...input, files: original })
  original[entry] = 'throw new Error("changed before reply")'
  const view = await pending
  t.after(() => view.service.dispose())
  assert.deepEqual(view.resolve(entry, code.indexOf(action)).target, target)
  const next = code.replace('records.invoke("update-contact-email"', 'records.invoke(selected')
  view.update(entry, next)
  assert.equal(view.resolve(entry, next.indexOf('selected')).coverage, 'partial')
  assert.throws(() => view.update('unadmitted.ts', ''))
  const replaced = await createFunctionLanguageService({ ...input, files: { ...files, 'directory/generated/server.ts': '' } })
  t.after(() => replaced.service.dispose())
  assert.equal(replaced.resolve(entry, code.indexOf(action)).coverage, 'stale')
})

test('typed aliases stay distinct even when two registers supply an identical action', async t => {
  const other = 'archive/registry.yaml'
  const expected = { ...basis, serviceDigest: digest('asCaller: [civil-records, prior]'),
    dependencies: { ...basis.dependencies, [other]: basis.dependencies[project]! } }
  const pair = generateFunctionDeclarations({
    basis: expected,
    registers: { ...registers, prior: { ...registers['civil-records'], member: 'archive', project: other } },
    functions: { change: { page: true, products: { 'civil-records': 'breg', prior: 'breg' } } },
  })
  const source = code.replace('civilRecords: records', 'archive: records')
  const view = await createFunctionLanguageService({ ...input, files: { ...files, [entry]: source }, declarations: pair, expected })
  t.after(() => view.service.dispose())
  assert.deepEqual(view.resolve(entry, source.indexOf(action)).target, { ...target, project: other, instance: 'prior' })
  assert.deepEqual(view.resolve(helper, js.indexOf(action)).target, target)
  const ambiguous = source.replace('const { archive: records } = ctx.asCaller',
    'const records = Math.random() ? ctx.asCaller.civilRecords : ctx.asCaller.archive')
  view.update(entry, ambiguous)
  const result = view.resolve(entry, ambiguous.indexOf(action))
  assert.equal(result.target, undefined)
  assert.equal(result.coverage, 'partial')
})

test('computed argument expressions and computed method access remain partial', async t => {
  const source = code.replace('records.invoke("update-contact-email"', 'records.invoke(flag ? "update-contact-email" : other')
  const computed = js.replace('civilRecords.invoke', 'civilRecords[method]').replace('export async function', 'const method = "invoke"\nexport async function')
  const view = await createFunctionLanguageService({ ...input, files: { [entry]: source, [helper]: computed } })
  t.after(() => view.service.dispose())
  for (const [path, text] of [[entry, source], [helper, computed]] as const) {
    const answer = view.resolve(path, text.indexOf(action))
    assert.equal(answer.coverage, 'partial')
    assert.equal(answer.target, undefined)
  }
})

test('an unbound project and a mismatched generator cannot supply a link', async t => {
  assert.throws(() => generateFunctionDeclarations({ ...binding, basis: { ...basis, dependencies: {} } }))
  assert.throws(() => generateFunctionDeclarations({ ...binding, basis: { ...basis, generatorVersion: '0.62.0' } }))
  const { digest: _digest, ...map } = structuredClone(declarations)
  map.registers[0]!.project = '../outside/registry.yaml'
  const malformed = { ...map, digest: digest(JSON.stringify(map)) }
  const view = await createFunctionLanguageService({ ...input, declarations: malformed })
  t.after(() => view.service.dispose())
  const answer = view.resolve(entry, code.indexOf(action))
  assert.equal(answer.target, undefined)
  assert.equal(answer.coverage, 'stale')
})
