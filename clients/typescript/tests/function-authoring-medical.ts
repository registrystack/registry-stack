// Explicit offline integration. Build the client and matching bregctl first.
// The preview is type-checked and bundled. Neither host nor Function is started.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { parse } from 'yaml'
import { createFunctionLanguageService, virtualService } from '../function-authoring.ts'
import { generateFunctionDeclarations, functionLibraries } from '../generate-function-declarations.ts'
import { packageVersion } from '../generator-package.ts'

test('Medical renewal matches the preview build, the worker and a fresh local Node request', async t => {
  const { buildPreview } = await import(new URL('../preview/build.mjs', import.meta.url).href)
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'function-authoring-')))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const root = realpathSync(fileURLToPath(new URL('../../../products/platform/examples/service-previews/medical-renewal/', import.meta.url)))
  const read = (path: string) => readFileSync(join(root, path), 'utf8')
  const digest = (path: string) => createHash('sha256').update(read(path)).digest('hex')
  const service = 'service.yaml'
  const declaration = parse(read(service))
  const project = declaration.products.breg.projects.licences.path + '/registry.yaml'
  const entry = 'functions/renew/index.ts'
  const preview = parse(read('dev.yaml')).preview
  const register = join(root, declaration.products.breg.projects.licences.path)
  const expected = {
    service, serviceDigest: digest(service), generatorVersion: packageVersion,
    dependencies: Object.fromEntries([project, 'project/plans/issue.rhai', 'project/plans/renew.rhai', 'manifest.yaml']
      .map(path => [path, digest(path)])),
  }
  assert.deepEqual(declaration.functions.renew.asCaller, ['licences'])
  assert.ok(declaration.functions.renew.callers.page)
  const artifact = join(directory, 'preview')
  await buildPreview({
    workspaceRoot: root, file: join(root, service), declarationDigest: expected.serviceDigest,
    serviceId: declaration.service.publicService, product: { id: 'licences', member: 'licences', project: register, profile: null },
    ui: { project: join(root, 'web'), output: join(root, 'web/dist') },
    preview: { ...preview, functions: ['renew'] }, functions: { renew: join(root, entry) },
    functionProducts: { renew: declaration.functions.renew.asCaller },
    manifestFunctions: [{ id: 'renew', timeoutSeconds: 10, bodyBytes: 1024 * 1024, concurrency: { perCaller: 1, total: 4 } }],
  }, artifact)
  const compiler = process.env.RSTACK_BREGCTL_BIN ?? 'bregctl'
  const result = spawnSync(compiler, ['generate', 'openapi', register, '--output', join(directory, 'schema')], { encoding: 'utf8' })
  assert.equal(result.status, 0, result.stderr)
  const openapi = readFileSync(join(directory, 'schema/generated/openapi.json'), 'utf8')
  const declarations = generateFunctionDeclarations({
    basis: expected, registers: { licences: { member: 'licences', project, openapi } },
    functions: { renew: { page: true, products: { licences: 'breg' } } },
  })
  const libraries = functionLibraries()
  const build = Object.fromEntries(Object.entries(declarations.files).filter(([name]) => !name.startsWith('generated/')))
  const sources = ['generated/service.licences.ts', 'generated/server.ts']
  for (const name of sources) build[name] = readFileSync(join(artifact, 'project', name), 'utf8')
  const { service: comparison } = virtualService(build, libraries, true)
  t.after(() => comparison.dispose())
  for (const name of sources) {
    assert.equal(comparison.getEmitOutput(name, true).outputFiles[0]?.text, declarations.files[name.replace(/\.ts$/, '.d.ts')])
  }
  const helper = 'functions/renew/helper.js'
  const files = {
    [entry]: read(entry), 'functions/renew/renew.ts': read('functions/renew/renew.ts'),
    'web/src/renewal-date.ts': read('web/src/renewal-date.ts'),
    [helper]: [
      '/** @param {import("@registrystack/client/functions").FunctionContext<"renew">} ctx */',
      'export function submit(ctx) {',
      '  const { licences } = ctx.asCaller',
      '  return licences.invoke("renew", { licenceId: "id", newExpiresOn: "2030-01-01" },',
      '    { preconditions: { licenceId: { ifMatch: "revision" } } })',
      '}',
    ].join('\n'),
  }
  const view = await createFunctionLanguageService({ files, libraries, declarations, expected })
  t.after(() => view.service.dispose())
  const provider = fileURLToPath(new URL('../dist/function-provider.js', import.meta.url))
  for (const path of [entry, helper] as const) {
    const text = files[path]!
    assert.deepEqual(view.service.getSemanticDiagnostics(path).map(d => d.code), [])
    const member = text.indexOf('licences }')
    const method = text.indexOf('invoke(')
    const offset = text.indexOf('"renew"', method) + 1
    assert.equal(view.resolve(path, member).target?.instance, 'licences')
    assert.equal(view.service.getDefinitionAtPosition(path, method)?.[0]?.fileName, 'generated/service.licences.d.ts')
    assert.ok(view.service.getSignatureHelpItems(path, offset, undefined)?.items.length)
    const answer = view.resolve(path, offset)
    assert.deepEqual(answer.target, {
      service, product: 'breg', instance: 'licences', project, module: null, container: null, kind: 'action', key: 'renew',
    })
    assert.equal(text.slice(answer.range!.start, answer.range!.start + answer.range!.length), 'renew')
    assert.match(read(project), /^  renew:$/m)
    const request = { version: 1, files, declarations, expected, path, offset }
    const node = spawnSync(process.execPath, [provider], { encoding: 'utf8', input: JSON.stringify(request) })
    assert.equal(node.status, 0, node.stderr)
    assert.deepEqual(JSON.parse(node.stdout), answer)
    const edited = text.replace('const { licences } = ctx.asCaller', 'ctx.asCaller.')
    const draft = await createFunctionLanguageService({ files: { ...files, [path]: edited }, libraries, declarations, expected })
    t.after(() => draft.service.dispose())
    const completion = draft.service.getCompletionsAtPosition(path, edited.indexOf('asCaller.') + 9, {})
    assert.deepEqual(completion?.entries.map(item => item.name), ['licences'])
  }
})
