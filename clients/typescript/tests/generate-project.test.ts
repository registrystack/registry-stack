import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const cli = fileURLToPath(new URL('../generate-project.ts', import.meta.url))
const root = fileURLToPath(new URL('../', import.meta.url))
const { name, version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { name: string; version: string }
const fixture = fileURLToPath(new URL('./fixtures/breg-list.openapi.json', import.meta.url))

for (const member of ['booking', 'notifications', 'flow', 'document-generation', 'documentGeneration']) {
  test('project generator rejects a register called ' + member + ' before writing files', t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-product-name-')))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    installLocalPackage(dir, false)
    const output = join(dir, 'service.ts')
    const module = join(dir, 'service.' + member + '.ts')
    writeFileSync(output, 'existing service')
    writeFileSync(module, 'existing register')
    const result = spawnSync(process.execPath, [cli, '--register', member + '=' + adapterExample, '--output', output], {
      encoding: 'utf8',
    })
    assert.equal(result.status, 1)
    assert.match(result.stderr, new RegExp('Register member ' + member + ' clashes with product .*Choose another member name'))
    assert.equal(readFileSync(output, 'utf8'), 'existing service')
    assert.equal(readFileSync(module, 'utf8'), 'existing register')
  })
}

test('a Casework-only preview generates a page and typed caller binding without a register compiler', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-casework-preview-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const installed = join(dir, 'node_modules', name)
  mkdirSync(dirname(installed), { recursive: true })
  symlinkSync(root, installed, 'dir')
  const output = join(dir, 'service.ts')
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, '--output', output, ...args], {
    encoding: 'utf8', env: { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'absent') },
  })
  const preview = ['--preview', '--products', 'casework']
  const result = run(...preview, '--preview-function', 'inbox=casework:casework')
  assert.equal(result.status, 0, result.stderr)
  const page = readFileSync(output, 'utf8')
  const server = readFileSync(join(dir, 'server.ts'), 'utf8')
  assert.doesNotMatch(page, /Register0|createRegistryServerClient|\/api\/functions\//u)
  assert.match(page, /export \{ functions, functionPaths \} from '\.\/routes\.js'/u)
  assert.match(server, /casework: new CaseworkClient/u)
  assert.doesNotMatch(server, /import .* as Register0|serverBregMembers/u)
  assert.match(readFileSync(join(dir, 'routes.ts'), 'utf8'), /\/api\/functions\/inbox/u)
  for (const args of [
    ['--products', 'casework'], ['--preview'], ['--preview', '--products', 'casework,documents'],
    [...preview, '--route-prefix', 'records=/registry/records'],
    [...preview, '--preview-function', 'inbox=records:breg'],
    [...preview, '--preview-machine-function', 'inbox'],
    [...preview, '--preview-public-function', 'inbox'],
    [...preview, '--preview-service-function', 'inbox=casework:casework'],
  ]) {
    assert.equal(run(...args).status, 1, args.join(' '))
    assert.equal(readFileSync(output, 'utf8'), page)
  }
})

for (const scenario of ['renamed writable registry', 'two registers', 'missing bregctl', 'failed compile', 'invalid route prefix', 'inside package', 'duplicate', 'incompatible package', 'compatible patch',
  'old Node', 'missing package', 'invalid author profile', 'blocked register', 'different compiler patch', 'older compiler minor', 'newer compiler minor', 'browser import map'] as const) {
  test('project generator: ' + scenario, t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-project-')))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const project = join(dir, 'project')
    const second = join(dir, 'second')
    mkdirSync(project)
    mkdirSync(second)
    const [major, minor] = version.split('.').map(Number)
    const compilerVersion = scenario === 'different compiler patch' ? major + '.' + minor + '.1'
      : scenario === 'older compiler minor' ? major + '.' + (minor! - 1) + '.0'
      : scenario === 'newer compiler minor' ? major + '.' + (minor! + 1) + '.0'
      : version
    const stub = join(dir, 'bregctl')
    writeFileSync(stub, [
      '#!/bin/sh',
      'set -eu',
      '[ "$1" != --version ] || { printf "bregctl %s\\n" "$BREG_TEST_VERSION"; exit 0; }',
      '[ "$1" = generate ] && [ "$2" = openapi ] && [ -d "$3" ] && [ "$4" = --output ] || exit 2',
      scenario === 'failed compile' ? 'printf "fixture compiler diagnostic\\n" >&2; exit 14' : 'mkdir -p "$5/generated"',
      'cp "$BREG_TEST_OPENAPI" "$5/generated/openapi.json"',
    ].join('\n'), { mode: 0o755 })
    const output = scenario === 'inside package'
      ? fileURLToPath(new URL('../round5-refused.ts', import.meta.url))
      : join(dir, 'app', 'service.ts')
    const installed = join(dir, 'node_modules', name)
    // Resolution stops at the first folder for the package, so an empty one keeps a client
    // installed above the temporary directory from answering for the missing package.
    mkdirSync(installed, { recursive: true })
    if (scenario !== 'missing package') {
      writeFileSync(join(installed, 'package.json'), JSON.stringify({
        name, version: scenario === 'incompatible package' ? '999.0.0' : scenario === 'compatible patch' ? version.replace(/\.\d+$/u, '.999') : version,
      }))
    }
    const products = scenario === 'browser import map' ? 'documents,casework,evidence' : 'casework'
    const args = ['--register', 'licences=' + project, '--products', products, '--output', output]
    if (scenario === 'browser import map') args.push('--author-profile', 'licences=facility-correction-author')
    let openapi = scenario === 'browser import map'
      ? fileURLToPath(new URL('../../../products/breg/generated/facility/generated/openapi.json', import.meta.url))
      : fixture
    if (scenario === 'renamed writable registry') {
      const source = JSON.parse(readFileSync(new URL('../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8'))
      source.info.title = 'my-registry'
      openapi = join(dir, 'my-registry.openapi.json')
      writeFileSync(openapi, JSON.stringify(source))
      args.push('--author-profile', 'licences=directory-editor')
    }
    if (scenario === 'invalid route prefix') args.push('--route-prefix', 'licences=/registry/../other')
    if (scenario === 'two registers') args.push('--register', 'other=' + second, '--route-prefix', 'other=/other')
    if (scenario === 'duplicate') args.push('--register', 'licences=' + second)
    if (scenario === 'invalid author profile') args.push('--author-profile', 'licences=x')
    if (scenario === 'blocked register') {
      args.push('--register', 'other=' + second, '--route-prefix', 'other=/other')
      mkdirSync(join(dir, 'app', 'service.other.ts'), { recursive: true })
      writeFileSync(output, '// Previous service')
    }
    const preload = scenario === 'old Node'
      ? ['--import', 'data:text/javascript,Object.defineProperty(process.versions,"node",{value:"22.13.0"})']
      : []
    const result = spawnSync(process.execPath, [...preload, cli, ...args], { encoding: 'utf8', env: {
      ...process.env, RSTACK_BREGCTL_BIN: scenario === 'missing bregctl' || scenario === 'inside package' || scenario === 'incompatible package'
        ? join(dir, 'missing') : stub, BREG_TEST_OPENAPI: openapi, BREG_TEST_VERSION: compilerVersion,
    } })
    if (scenario === 'failed compile') assert.match(result.stderr, /^fixture compiler diagnostic$/mu)
    const failure = {
      'missing bregctl': /bregctl.*PATH.*RSTACK_BREGCTL_BIN/u,
      'failed compile': /bregctl.*compile.*licences.*14/u,
      'invalid route prefix': /invalid route prefix for licences/iu,
      'inside package': /output.*inside.*package/iu,
      'incompatible package': /Generator version .* installed .* version 999\.0\.0.* regenerate .* install /iu,
      duplicate: /duplicate.*licences/iu,
      'old Node': /^.*requires Node(?:\.js)? 24 or later\.\n$/u,
      'missing package': /install @registrystack\/client in the application/iu,
      'invalid author profile': /cannot start Proposals in licences/u,
      'older compiler minor': /bregctl version .* is incompatible with client version /u,
      'newer compiler minor': /bregctl version .* is incompatible with client version /u,
      'blocked register': /rename.*service\.other\.ts/u,
    }
    if (scenario === 'browser import map') {
      assert.equal(result.status, 0, result.stderr)
      const readme = readFileSync(join(root, 'README.md'), 'utf8')
      const importMap = /<script type="importmap">\s*([\s\S]*?)\s*<\/script>/u.exec(readme)?.[1]
      assert.ok(importMap, 'The README must document the import map')
      const tsc = join(root, 'node_modules/typescript/bin/tsc')
      const installed = join(dir, 'node_modules', name)
      const publicDir = join(dir, 'public')
      writeFileSync(join(installed, 'package.json'), readFileSync(join(root, 'package.json')))
      const built = join(installed, 'dist')
      const build = spawnSync(process.execPath, [tsc, '-p', join(root, 'tsconfig.browser.json'), '--outDir', built],
        { encoding: 'utf8' })
      assert.equal(build.status, 0, build.stdout + build.stderr)
      const compile = spawnSync(process.execPath, [tsc, '--strict', '--target', 'ES2023', '--module', 'ESNext',
        '--moduleResolution', 'Bundler', '--outDir', publicDir, output], { encoding: 'utf8' })
      assert.equal(compile.status, 0, compile.stdout + compile.stderr)
      writeFileSync(join(publicDir, 'package.json'), '{"type":"module"}')
      cpSync(built, join(publicDir, 'vendor/registry-client'), { recursive: true })
      const run = spawnSync(process.execPath, ['--input-type=module', '-', publicDir, importMap], {
        encoding: 'utf8',
        input: `
import assert from 'node:assert/strict'
import { registerHooks } from 'node:module'
import { pathToFileURL } from 'node:url'
const base = pathToFileURL(process.argv[2] + '/')
const { imports } = JSON.parse(process.argv[3])
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith('@registrystack/')) {
      assert.ok(Object.hasOwn(imports, specifier), 'Missing import map entry for ' + specifier)
      specifier = new URL(imports[specifier].slice(1), base).href
    }
    return nextResolve(specifier, context)
  },
})
const { createRegistryClient } = await import(new URL('service.js', base).href)
const client = createRegistryClient({ baseUrl: 'https://registry.example' })
assert.equal(typeof client.licences.proposals.attach, 'function')
assert.equal(typeof client.documents.upload, 'function')
`,
      })
      assert.equal(run.status, 0, run.stdout + run.stderr)
      return
    }
    if (scenario === 'renamed writable registry' || scenario === 'two registers' || scenario === 'compatible patch' || scenario === 'different compiler patch') {
      assert.equal(result.status, 0, result.stderr)
      const service = readFileSync(output, 'utf8')
      assert.match(service, /licences: member0/u)
      assert.match(service, /casework: new CaseworkClient/u)
      assert.ok(existsSync(join(dir, 'app', 'service.licences.ts')))
      const register = readFileSync(join(dir, 'app', 'service.licences.ts'), 'utf8')
      for (const source of [service, register]) {
        assert.ok(source.includes('Stack version ' + version))
        assert.ok(source.includes('client version ' + version))
      }
      const registerImports = register.split('\n').filter(line => line.startsWith('import '))
      assert.deepEqual(new Set(registerImports.map(line => line.split(' from ')[1])),
        new Set([JSON.stringify(name + '/core'), JSON.stringify(name + '/schema')]))
      assert.ok(service.includes('from ' + JSON.stringify(name + '/products/casework')))
      if (scenario === 'renamed writable registry' || scenario === 'two registers') {
        const tsc = join(root, 'node_modules/typescript/bin/tsc')
        const installed = join(dir, 'node_modules', name)
        mkdirSync(installed, { recursive: true })
        writeFileSync(join(installed, 'package.json'), readFileSync(join(root, 'package.json')))
        const built = join(installed, 'dist')
        const build = spawnSync(process.execPath, [tsc, '-p', join(root, 'tsconfig.browser.json'), '--outDir', built],
          { encoding: 'utf8' })
        assert.equal(build.status, 0, build.stdout + build.stderr)
        const config = join(dir, 'tsconfig.json')
        writeFileSync(join(dir, 'package.json'), JSON.stringify({ type: 'module' }))
        const files = ['app/service.ts']
        if (scenario === 'renamed writable registry') {
          files.push('app/contact-patch.ts')
          writeFileSync(join(dir, 'app', 'contact-patch.ts'), `
import type { Operations } from './service.licences.js'

type ContactPatch = Operations['records.contact.patch']['input']['body']

export const patch: ContactPatch = [
  { op: 'add', path: '/data/email', value: 'contact@example.org' },
  { op: 'replace', path: '/data/jurisdiction', value: { code: 'north' } },
  { op: 'test', path: '/data/name', value: null },
]

// @ts-expect-error Every Contact Patch operation requires a value.
export const missingValue: ContactPatch = [{ op: 'replace', path: '/data/name' }]
// @ts-expect-error Contact Patch accepts only declared data paths.
export const unknownPath: ContactPatch = [{ op: 'add', path: '/data/unknown', value: 'x' }]
// @ts-expect-error Contact Patch supports add, replace and test.
export const unsupportedOperation: ContactPatch = [{ op: 'remove', path: '/data/name', value: null }]
// @ts-expect-error Contact Patch values must be JSON.
export const nonJsonValue: ContactPatch = [{ op: 'test', path: '/data/name', value: () => 'x' }]
`)
        }
        for (const moduleResolution of ['NodeNext', 'Bundler']) {
          writeFileSync(config, JSON.stringify({
            compilerOptions: {
              target: 'ES2023', module: moduleResolution === 'NodeNext' ? 'NodeNext' : 'ESNext',
              moduleResolution, strict: true, types: [],
            },
            files,
          }))
          const check = spawnSync(process.execPath, [tsc, '--noEmit', '-p', config], { encoding: 'utf8' })
          assert.equal(check.status, 0, moduleResolution + '\n' + check.stdout + check.stderr)
        }
      }
      if (scenario === 'two registers') {
        assert.match(service, /other: member1/u)
        assert.match(service, /"\/other"/u)
        assert.ok(existsSync(join(dir, 'app', 'service.other.ts')))
      }
    } else {
      assert.equal(result.status, 1, result.stdout + result.stderr)
      assert.match(result.stderr, failure[scenario])
      if (scenario === 'older compiler minor' || scenario === 'newer compiler minor') {
        assert.ok(result.stderr.includes(compilerVersion))
        assert.ok(result.stderr.includes(version))
        const readme = readFileSync(join(root, 'README.md'), 'utf8')
        const documented = /^bregctl version (\d+\.\d+\.\d+) is incompatible with client version (\d+\.\d+\.\d+)\. .*$/mu.exec(readme)
        assert.ok(documented, 'The README must show the generator refusal')
        const expected = documented[0].replace('bregctl version ' + documented[1], 'bregctl version ' + compilerVersion)
          .replace('client version ' + documented[2], 'client version ' + version)
        assert.equal(result.stderr.trim(), expected)
      }
      if (scenario === 'blocked register') {
        assert.ok(existsSync(join(dir, 'app', 'service.licences.ts')))
        assert.equal(readFileSync(output, 'utf8'), '// Previous service')
        return
      }
      assert.ok(!existsSync(output))
      assert.ok(!existsSync(join(dir, 'app', 'service.licences.ts')))
      if (scenario === 'incompatible package') {
        assert.ok(!existsSync(dirname(output)))
        const registerCli = join(root, 'generate.ts')
        const result = spawnSync(process.execPath, [registerCli, '--breg', fixture, output], { encoding: 'utf8' })
        assert.equal(result.status, 1)
        assert.match(result.stderr, failure[scenario])
        assert.ok(!existsSync(output))
      }
    }
  })
}

const adapterExample = fileURLToPath(new URL('../../../products/adapter/examples/dhis2-tracker', import.meta.url))
const govstackExample = fileURLToPath(new URL('../../../products/adapter/examples/breg-govstack', import.meta.url))

function installLocalPackage(dir: string, buildDist: boolean): void {
  const installed = join(dir, 'node_modules', name)
  mkdirSync(installed, { recursive: true })
  writeFileSync(join(installed, 'package.json'), readFileSync(join(root, 'package.json')))
  if (!buildDist) return
  const tsc = join(root, 'node_modules/typescript/bin/tsc')
  const build = spawnSync(process.execPath, [tsc, '-p', join(root, 'tsconfig.browser.json'), '--outDir', join(installed, 'dist')],
    { encoding: 'utf8' })
  assert.equal(build.status, 0, build.stdout + build.stderr)
}

function checkServiceTypes(dir: string, entry: string, emitTo?: string): void {
  const tsc = join(root, 'node_modules/typescript/bin/tsc')
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ type: 'module' }))
  const config = join(dir, 'tsconfig.json')
  for (const moduleResolution of ['NodeNext', 'Bundler']) {
    writeFileSync(config, JSON.stringify({
      compilerOptions: {
        target: 'ES2023', module: moduleResolution === 'NodeNext' ? 'NodeNext' : 'ESNext',
        moduleResolution, strict: true, types: [],
      },
      files: [entry],
    }))
    const output = emitTo && moduleResolution === 'NodeNext' ? ['--outDir', emitTo] : ['--noEmit']
    const check = spawnSync(process.execPath, [tsc, ...output, '-p', config], { encoding: 'utf8' })
    assert.equal(check.status, 0, moduleResolution + '\n' + check.stdout + check.stderr)
  }
}

test('project generator: Adapter example with generated/openapi.json generates a server-only service member without bregctl', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-example-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  installLocalPackage(dir, true)
  const output = join(dir, 'app', 'service.ts')
  const result = spawnSync(process.execPath, [
    cli, '--register', 'tracker=' + adapterExample, '--route-prefix', 'tracker=/legacy', '--output', output,
  ], {
    encoding: 'utf8',
    env: { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'), RSTACK_ADAPTERCTL_BIN: join(dir, 'missing-adapterctl') },
  })
  assert.equal(result.status, 0, result.stderr)
  const service = readFileSync(output, 'utf8')
  const moduleCode = readFileSync(join(dir, 'app', 'service.tracker.ts'), 'utf8')
  assert.match(moduleCode, /"records-get\.person":/u)
  assert.doesNotMatch(moduleCode, /export const profiles =/u)
  assert.match(service, /tracker: member0/u)
  assert.match(service, /"\/legacy"/u)
  assert.match(service, /export function createRegistryClient\(options: PageClientOptions\): RegistryClient/u)
  writeFileSync(join(dir, 'app', 'check.ts'), `
import { createRegistryClient, createRegistryServerClient } from './service.js'
const page = createRegistryClient({ baseUrl: 'https://registry.example' })
// @ts-expect-error Adapter members are server-only
void page.tracker
const server = createRegistryServerClient({ baseUrl: 'https://registry.example', token: () => 'fixture' })
void server.tracker.call('records-get.person', { path: { recordId: 'p1' } })
`)
  checkServiceTypes(dir, 'app/check.ts')
  // Verify runtime server-only isolation and route prefix dispatch.
  const tsc = join(root, 'node_modules/typescript/bin/tsc')
  const compile = spawnSync(process.execPath, [tsc, '--strict', '--target', 'ES2023', '--module', 'NodeNext',
    '--moduleResolution', 'NodeNext', '--outDir', join(dir, 'out'), output], { encoding: 'utf8' })
  assert.equal(compile.status, 0, compile.stdout + compile.stderr)
  const mod = await import(join(dir, 'out', 'service.js'))
  const page = mod.createRegistryClient({ baseUrl: 'https://registry.example' })
  assert.equal('tracker' in page, false)
  let seenUrl = ''
  const server = mod.createRegistryServerClient({
    baseUrl: 'https://registry.example',
    token: () => 'fixture',
    fetch: async (url: string | URL) => {
      seenUrl = String(url)
      return Response.json({
        data: { recordId: 'p1', domainData: { org_unit: 'OU-1', tracked_entity_type: 'person' } },
        meta: { datasetId: 'persons', recordTypeId: 'person', registryId: 'dhis2-tracker-registry' },
      })
    },
  })
  assert.equal('tracker' in server, true)
  const answer = await server.tracker.call('records-get.person', { path: { recordId: 'p1' } })
  assert.equal(seenUrl, 'https://registry.example/legacy/v1/records/person/p1')
  assert.equal(answer.data.data.recordId, 'p1')
})

test('project generator: mixed BReg and GovStack Adapter service keeps Adapter server-only', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-mixed-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  installLocalPackage(dir, true)
  const bregProject = join(dir, 'breg-project')
  mkdirSync(bregProject)
  writeFileSync(join(bregProject, 'registry.yaml'), 'kind: RegistryProject\n')
  const stub = join(dir, 'bregctl')
  writeFileSync(stub, [
    '#!/bin/sh',
    'set -eu',
    '[ "$1" != --version ] || { printf "bregctl %s\\n" "$BREG_TEST_VERSION"; exit 0; }',
    '[ "$1" = generate ] && [ "$2" = openapi ] && [ -d "$3" ] && [ "$4" = --output ] || exit 2',
    'mkdir -p "$5/generated"',
    'cp "$BREG_TEST_OPENAPI" "$5/generated/openapi.json"',
  ].join('\n'), { mode: 0o755 })
  const output = join(dir, 'app', 'service.ts')
  const result = spawnSync(process.execPath, [
    cli, '--register', 'licences=' + bregProject, '--register', 'contacts=' + govstackExample,
    '--route-prefix', 'contacts=/adapter', '--products', 'casework', '--output', output,
  ], {
    encoding: 'utf8',
    env: { ...process.env, RSTACK_BREGCTL_BIN: stub, BREG_TEST_OPENAPI: fixture, BREG_TEST_VERSION: version },
  })
  assert.equal(result.status, 0, result.stderr)
  writeFileSync(join(dir, 'app', 'check.ts'), `
import { createRegistryClient, createRegistryServerClient } from './service.js'
const page = createRegistryClient({ baseUrl: 'https://registry.example' })
void page.licences
void page.casework
// @ts-expect-error Adapter members are server-only
void page.contacts
const server = createRegistryServerClient({ baseUrl: 'https://registry.example', token: () => 'fixture' })
void server.licences
void server.casework
void server.contacts.call('getCallerCapabilities')
`)
  checkServiceTypes(dir, 'app/check.ts')
})

for (const scenario of ['compiles with adapterctl', 'missing adapterctl', 'older adapterctl minor', 'failed adapterctl compile'] as const) {
  test('project generator: self-contained Adapter project (' + scenario + ')', t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapterctl-')))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    installLocalPackage(dir, false)
    const project = join(dir, 'adapter')
    mkdirSync(project)
    writeFileSync(join(project, 'project.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n')
    writeFileSync(join(project, 'pack.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1\nkind: AdapterPack\n')
    const [major, minor] = version.split('.').map(Number)
    const toolVersion = scenario === 'older adapterctl minor' ? major + '.' + (minor! - 1) + '.0' : version
    const stub = join(dir, 'adapterctl')
    writeFileSync(stub, [
      '#!/bin/sh',
      'set -eu',
      '[ "$1" != --version ] || { printf "adapterctl %s\\n" "$ADAPTER_TEST_VERSION"; exit 0; }',
      '[ "$1" = compile ] && [ -d "$2" ] && [ "$3" = --output ] || exit 2',
      scenario === 'failed adapterctl compile' ? 'exit 12' : 'cp "$ADAPTER_TEST_OPENAPI" "$4"',
    ].join('\n'), { mode: 0o755 })
    const output = join(dir, 'app', 'service.ts')
    const result = spawnSync(process.execPath, [cli, '--register', 'tracker=' + project, '--output', output], {
      encoding: 'utf8',
      env: {
        ...process.env,
        RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'),
        RSTACK_ADAPTERCTL_BIN: scenario === 'missing adapterctl' ? join(dir, 'missing-adapterctl') : stub,
        ADAPTER_TEST_OPENAPI: join(adapterExample, 'generated', 'openapi.json'),
        ADAPTER_TEST_VERSION: toolVersion,
      },
    })
    if (scenario === 'compiles with adapterctl') {
      assert.equal(result.status, 0, result.stderr)
      assert.ok(existsSync(join(dir, 'app', 'service.tracker.ts')))
    } else {
      assert.equal(result.status, 1, result.stdout + result.stderr)
      const expected = {
        'missing adapterctl': /adapterctl.*PATH.*RSTACK_ADAPTERCTL_BIN/u,
        'older adapterctl minor': /adapterctl version .* is incompatible with client version /u,
        'failed adapterctl compile': /adapterctl.*compile.*tracker.*12/u,
      }[scenario]
      assert.match(result.stderr, expected)
      assert.ok(!existsSync(output))
    }
  })
}

for (const scenario of ['ambiguous manifests', 'non-adapter project.yaml', 'uncompiled without pack', 'author-profile on adapter'] as const) {
  test('project generator: selection rule refuses ' + scenario, t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-select-')))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    installLocalPackage(dir, false)
    const project = join(dir, 'project')
    mkdirSync(project)
    const args = ['--register', 'tracker=' + project, '--output', join(dir, 'app', 'service.ts')]
    if (scenario === 'ambiguous manifests') {
      writeFileSync(join(project, 'registry.yaml'), 'kind: RegistryProject\n')
      writeFileSync(join(project, 'project.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n')
    } else if (scenario === 'non-adapter project.yaml') {
      writeFileSync(join(project, 'project.yaml'), 'kind: OtherProject\n')
    } else if (scenario === 'uncompiled without pack') {
      writeFileSync(join(project, 'project.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n')
    } else if (scenario === 'author-profile on adapter') {
      args[1] = 'tracker=' + adapterExample
      args.push('--author-profile', 'tracker=editor')
    }
    const result = spawnSync(process.execPath, [cli, ...args], {
      encoding: 'utf8',
      env: { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'), RSTACK_ADAPTERCTL_BIN: join(dir, 'missing-adapterctl') },
    })
    assert.equal(result.status, 1, result.stdout + result.stderr)
    const expected = {
      'ambiguous manifests': /both registry\.yaml and project\.yaml/u,
      'non-adapter project.yaml': /AdapterProject/u,
      'uncompiled without pack': /generated\/openapi\.json.*pack\.yaml/u,
      'author-profile on adapter': /Adapter.*author-profile/iu,
    }[scenario]
    assert.match(result.stderr, expected)
  })
}

for (const [label, manifest] of [
  ['double-quoted scalars', 'apiVersion: "id.registrystack.org/formats/adapter/project/v1alpha1"\nkind: "AdapterProject"\n'],
  ['single-quoted keys and document markers', '---\n# comment\n\'apiVersion\': \'id.registrystack.org/formats/adapter/project/v1alpha1\' # inline\n"kind": \'AdapterProject\'\n...\n'],
  ['indented block mapping', '  apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\n  kind: "AdapterProject"\n  project:\n    id: sample\n'],
  ['flow mapping JSON form', '{"apiVersion":"id.registrystack.org/formats/adapter/project/v1alpha1","kind":"AdapterProject"}\n'],
  ['next-line and block scalar values', 'apiVersion:\n  "id.registrystack.org/formats/adapter/project/v1alpha1"\nkind: >-\n  AdapterProject\n'],
  ['unicode escape after multiline sibling', 'notes: |\n  apiVersion: wrong\n  kind: Wrong\napiVersion: "id.registrystack.org/formats/adapter/project/v1alpha1"\nkind: "\\u0041dapterProject"\n'],
  ['explicit flow mapping key', '{apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1, ? kind: AdapterProject}\n'],
  ['explicit block mapping keys', '? apiVersion\n: id.registrystack.org/formats/adapter/project/v1alpha1\n? kind\n: AdapterProject\n'],
  ['UTF-8 BOM with CRLF and YAML 1.2 directive', '\uFEFF%YAML 1.2\r\n---\r\napiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\r\nkind: AdapterProject\r\n'],
] as const) {
  test('project generator: selects Adapter project from parsed YAML (' + label + ')', t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-yaml-')))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    installLocalPackage(dir, false)
    const project = join(dir, 'adapter')
    mkdirSync(join(project, 'generated'), { recursive: true })
    writeFileSync(join(project, 'project.yaml'), manifest)
    cpSync(join(adapterExample, 'generated', 'openapi.json'), join(project, 'generated', 'openapi.json'))
    const output = join(dir, 'app', 'service.ts')
    const result = spawnSync(process.execPath, [cli, '--register', 'tracker=' + project, '--output', output], {
      encoding: 'utf8',
      env: { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'), RSTACK_ADAPTERCTL_BIN: join(dir, 'missing-adapterctl') },
    })
    assert.equal(result.status, 0, result.stderr)
    const service = readFileSync(output, 'utf8')
    assert.match(service, /function serverRegisterMembers/u)
    assert.doesNotMatch(service, /function registerMembers/u)
    assert.ok(existsSync(join(dir, 'app', 'service.tracker.ts')))
  })
}

for (const [label, manifest] of [
  ['nested header fields', 'nested:\n  apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\n  kind: AdapterProject\n'],
  ['header lines inside block scalar', 'notes: |\n  apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\n  kind: AdapterProject\n'],
  ['header lines inside multiline quoted string', 'notes: "line\napiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n"\n'],
  ['duplicate top-level kind', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: OtherProject\nkind: AdapterProject\n'],
  ['multi-document stream', '---\napiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n---\nkind: Second\n'],
  ['non-string kind value', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: [AdapterProject]\n'],
  ['explicit flow duplicate key', '{apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1, kind: AdapterProject, ? kind: Other}\n'],
  ['malformed nested flow collection', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\nmap: [}\n  ]\n'],
  ['duplicate nested mapping key', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\nnested: {a: 1, a: 2}\n'],
  ['YAML anchor on sibling', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\nshared: &a value\n'],
  ['YAML alias on sibling', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\nother: *missing\n'],
  ['application-specific tag', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\nextra: !custom value\n'],
  ['standard explicit tag', 'apiVersion: !!str id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n'],
  ['plain merge key', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n<<: {a: 1}\n'],
  ['non-string plain key', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n1: value\n'],
  ['nesting past 128 levels', 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\ndeep: ' + '['.repeat(128) + ']'.repeat(128) + '\n'],
] as const) {
  test('project generator: refuses invalid or non-top-level Adapter manifest (' + label + ')', t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-yaml-refuse-')))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    installLocalPackage(dir, false)
    const project = join(dir, 'project')
    mkdirSync(join(project, 'generated'), { recursive: true })
    writeFileSync(join(project, 'project.yaml'), manifest)
    cpSync(join(adapterExample, 'generated', 'openapi.json'), join(project, 'generated', 'openapi.json'))
    const result = spawnSync(process.execPath, [cli, '--register', 'tracker=' + project, '--output', join(dir, 'app', 'service.ts')], {
      encoding: 'utf8',
      env: { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'), RSTACK_ADAPTERCTL_BIN: join(dir, 'missing-adapterctl') },
    })
    assert.equal(result.status, 1, result.stdout + result.stderr)
    assert.match(result.stderr, /AdapterProject/u)
  })
}

test('project generator: quoted Adapter YAML falls back to adapterctl and keeps ambiguity refusal', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-yaml-fallback-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  installLocalPackage(dir, false)
  const quotedManifest = '"apiVersion": "id.registrystack.org/formats/adapter/project/v1alpha1"\n\'kind\': "AdapterProject"\n'

  const project = join(dir, 'adapter')
  mkdirSync(project)
  writeFileSync(join(project, 'project.yaml'), quotedManifest)
  writeFileSync(join(project, 'pack.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1\nkind: AdapterPack\n')
  const stub = join(dir, 'adapterctl')
  writeFileSync(stub, [
    '#!/bin/sh',
    'set -eu',
    '[ "$1" != --version ] || { printf "adapterctl %s\\n" "$ADAPTER_TEST_VERSION"; exit 0; }',
    '[ "$1" = compile ] && [ -d "$2" ] && [ "$3" = --output ] || exit 2',
    'cp "$ADAPTER_TEST_OPENAPI" "$4"',
  ].join('\n'), { mode: 0o755 })
  const output = join(dir, 'app', 'service.ts')
  const compiled = spawnSync(process.execPath, [cli, '--register', 'tracker=' + project, '--output', output], {
    encoding: 'utf8',
    env: {
      ...process.env,
      RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'),
      RSTACK_ADAPTERCTL_BIN: stub,
      ADAPTER_TEST_OPENAPI: join(adapterExample, 'generated', 'openapi.json'),
      ADAPTER_TEST_VERSION: version,
    },
  })
  assert.equal(compiled.status, 0, compiled.stderr)
  assert.ok(existsSync(join(dir, 'app', 'service.tracker.ts')))

  writeFileSync(join(project, 'registry.yaml'), 'kind: RegistryProject\n')
  const ambiguous = spawnSync(process.execPath, [cli, '--register', 'tracker=' + project, '--output', join(dir, 'ambiguous', 'service.ts')], {
    encoding: 'utf8',
    env: { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'), RSTACK_ADAPTERCTL_BIN: stub },
  })
  assert.equal(ambiguous.status, 1, ambiguous.stdout + ambiguous.stderr)
  assert.match(ambiguous.stderr, /both registry\.yaml and project\.yaml/u)
})

test('project generator: explicit flow key hands off to adapterctl and malformed YAML refuses before compiler', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-handoff-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  installLocalPackage(dir, false)
  const invoked = join(dir, 'invoked')
  const stub = join(dir, 'adapterctl')
  writeFileSync(stub, [
    '#!/bin/sh',
    'set -eu',
    'if [ "$1" = --version ]; then printf "adapterctl %s\\n" "$ADAPTER_TEST_VERSION"; exit 0; fi',
    'printf called > "$ADAPTER_INVOKED_FILE"',
    '[ "$1" = compile ] && [ -d "$2" ] && [ "$3" = --output ] || exit 2',
    'cp "$ADAPTER_TEST_OPENAPI" "$4"',
  ].join('\n'), { mode: 0o755 })

  const validProject = join(dir, 'valid')
  mkdirSync(validProject)
  writeFileSync(join(validProject, 'project.yaml'), '{apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1, ? kind: AdapterProject}\n')
  writeFileSync(join(validProject, 'pack.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1\nkind: AdapterPack\n')
  const ok = spawnSync(process.execPath, [cli, '--register', 'tracker=' + validProject, '--output', join(dir, 'ok', 'service.ts')], {
    encoding: 'utf8',
    env: {
      ...process.env,
      RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'),
      RSTACK_ADAPTERCTL_BIN: stub,
      ADAPTER_TEST_OPENAPI: join(adapterExample, 'generated', 'openapi.json'),
      ADAPTER_TEST_VERSION: version,
      ADAPTER_INVOKED_FILE: invoked,
    },
  })
  assert.equal(ok.status, 0, ok.stderr)
  assert.ok(existsSync(invoked))

  rmSync(invoked, { force: true })
  const badProject = join(dir, 'bad')
  mkdirSync(badProject)
  writeFileSync(join(badProject, 'project.yaml'), '{apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1, kind: AdapterProject, ? kind: Other}\n')
  writeFileSync(join(badProject, 'pack.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1\nkind: AdapterPack\n')
  const refused = spawnSync(process.execPath, [cli, '--register', 'tracker=' + badProject, '--output', join(dir, 'bad-out', 'service.ts')], {
    encoding: 'utf8',
    env: {
      ...process.env,
      RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'),
      RSTACK_ADAPTERCTL_BIN: stub,
      ADAPTER_TEST_OPENAPI: join(adapterExample, 'generated', 'openapi.json'),
      ADAPTER_TEST_VERSION: version,
      ADAPTER_INVOKED_FILE: invoked,
    },
  })
  assert.equal(refused.status, 1, refused.stdout + refused.stderr)
  assert.match(refused.stderr, /AdapterProject/u)
  assert.ok(!existsSync(invoked), 'adapterctl must not run for malformed project.yaml')
})

test('project generator: enforces 1 MiB manifest bound and strict UTF-8 decoding', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-bounds-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  installLocalPackage(dir, false)
  const maxBytes = 1024 * 1024
  const head = 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\npadding: "'
  const tail = '"\n'
  const runFor = (subdir: string, payload: Buffer | string) => {
    const project = join(dir, subdir)
    mkdirSync(join(project, 'generated'), { recursive: true })
    writeFileSync(join(project, 'project.yaml'), payload)
    cpSync(join(adapterExample, 'generated', 'openapi.json'), join(project, 'generated', 'openapi.json'))
    return spawnSync(process.execPath, [cli, '--register', 'tracker=' + project, '--output', join(dir, 'out-' + subdir, 'service.ts')], {
      encoding: 'utf8',
      env: { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'), RSTACK_ADAPTERCTL_BIN: join(dir, 'missing-adapterctl') },
    })
  }

  const exact = head + 'x'.repeat(maxBytes - head.length - tail.length) + tail
  assert.equal(Buffer.byteLength(exact, 'utf8'), maxBytes)
  const exactRes = runFor('exact-1mib', exact)
  assert.equal(exactRes.status, 0, exactRes.stderr)

  const over = Buffer.concat([Buffer.from(exact, 'utf8'), Buffer.from([0xff])])
  assert.equal(over.length, maxBytes + 1)
  const overRes = runFor('over-1mib', over)
  assert.equal(overRes.status, 1, overRes.stdout + overRes.stderr)
  assert.match(overRes.stderr, /1048576|1 MiB|limit/iu)

  const badUtf8 = Buffer.concat([
    Buffer.from('apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n# ', 'utf8'),
    Buffer.from([0xff, 0xfe, 0x0a]),
  ])
  const badUtf8Res = runFor('bad-utf8', badUtf8)
  assert.equal(badUtf8Res.status, 1, badUtf8Res.stdout + badUtf8Res.stderr)
  assert.match(badUtf8Res.stderr, /UTF-8/iu)
})

test('project generator: rejects special files without blocking, allows symlinked regular manifests, and preserves filesystem errors', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-fs-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  installLocalPackage(dir, false)
  const env = { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'), RSTACK_ADAPTERCTL_BIN: join(dir, 'missing-adapterctl') }

  // Symlink to a regular project.yaml works.
  const targetManifest = join(dir, 'real-project.yaml')
  writeFileSync(targetManifest, 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n')
  const linkedProject = join(dir, 'linked')
  mkdirSync(join(linkedProject, 'generated'), { recursive: true })
  symlinkSync(targetManifest, join(linkedProject, 'project.yaml'))
  cpSync(join(adapterExample, 'generated', 'openapi.json'), join(linkedProject, 'generated', 'openapi.json'))
  const linkedRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + linkedProject, '--output', join(dir, 'out-linked', 'service.ts')], { encoding: 'utf8', env })
  assert.equal(linkedRes.status, 0, linkedRes.stderr)

  // Directory at project.yaml is refused as non-regular file.
  const dirManifestProject = join(dir, 'dir-manifest')
  mkdirSync(join(dirManifestProject, 'project.yaml'), { recursive: true })
  const dirManifestRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + dirManifestProject, '--output', join(dir, 'out-dir', 'service.ts')], { encoding: 'utf8', env })
  assert.equal(dirManifestRes.status, 1, dirManifestRes.stdout + dirManifestRes.stderr)
  assert.match(dirManifestRes.stderr, /regular file|EISDIR/iu)

  // FIFO and symlink-to-FIFO at project.yaml fail immediately without blocking.
  if (process.platform !== 'win32') {
    const fifoProject = join(dir, 'fifo-project')
    mkdirSync(fifoProject)
    const fifoPath = join(fifoProject, 'project.yaml')
    const mkfifo = spawnSync('mkfifo', [fifoPath], { encoding: 'utf8' })
    assert.equal(mkfifo.status, 0, mkfifo.stderr)
    const fifoRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + fifoProject, '--output', join(dir, 'out-fifo', 'service.ts')], {
      encoding: 'utf8', env, timeout: 60_000,
    })
    assert.equal(fifoRes.error, undefined, 'FIFO read must not time out or block')
    assert.equal(fifoRes.status, 1, fifoRes.stdout + fifoRes.stderr)
    assert.match(fifoRes.stderr, /regular file/iu)

    const fifoLinkProject = join(dir, 'fifo-link-project')
    mkdirSync(fifoLinkProject)
    symlinkSync(fifoPath, join(fifoLinkProject, 'project.yaml'))
    const fifoLinkRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + fifoLinkProject, '--output', join(dir, 'out-fifo-link', 'service.ts')], {
      encoding: 'utf8', env, timeout: 60_000,
    })
    assert.equal(fifoLinkRes.error, undefined, 'symlink-to-FIFO read must not time out or block')
    assert.equal(fifoLinkRes.status, 1, fifoLinkRes.stdout + fifoLinkRes.stderr)
    assert.match(fifoLinkRes.stderr, /regular file/iu)

    if (existsSync('/dev/zero')) {
      const devZeroProject = join(dir, 'dev-zero-project')
      mkdirSync(devZeroProject)
      symlinkSync('/dev/zero', join(devZeroProject, 'project.yaml'))
      const devZeroRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + devZeroProject, '--output', join(dir, 'out-dev-zero', 'service.ts')], {
        encoding: 'utf8', env, timeout: 60_000,
      })
      assert.equal(devZeroRes.error, undefined, 'character device read must not block')
      assert.equal(devZeroRes.status, 1, devZeroRes.stdout + devZeroRes.stderr)
      assert.match(devZeroRes.stderr, /regular file/iu)
    }
  }

  // Dangling symlink at project.yaml does not fall through to BReg.
  const danglingProject = join(dir, 'dangling-project')
  mkdirSync(danglingProject)
  symlinkSync(join(dir, 'does-not-exist.yaml'), join(danglingProject, 'project.yaml'))
  const danglingRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + danglingProject, '--output', join(dir, 'out-dangling', 'service.ts')], { encoding: 'utf8', env })
  assert.equal(danglingRes.status, 1, danglingRes.stdout + danglingRes.stderr)
  assert.doesNotMatch(danglingRes.stderr, /Cannot find bregctl/u)
  assert.match(danglingRes.stderr, /ENOENT|project\.yaml/u)

  // Dangling symlink at registry.yaml beside valid project.yaml still triggers two-marker refusal.
  const danglingAmbiguous = join(dir, 'dangling-ambiguous')
  mkdirSync(join(danglingAmbiguous, 'generated'), { recursive: true })
  symlinkSync(join(dir, 'missing-registry.yaml'), join(danglingAmbiguous, 'registry.yaml'))
  writeFileSync(join(danglingAmbiguous, 'project.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n')
  cpSync(join(adapterExample, 'generated', 'openapi.json'), join(danglingAmbiguous, 'generated', 'openapi.json'))
  const danglingAmbRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + danglingAmbiguous, '--output', join(dir, 'out-dangling-amb', 'service.ts')], { encoding: 'utf8', env })
  assert.equal(danglingAmbRes.status, 1, danglingAmbRes.stdout + danglingAmbRes.stderr)
  assert.match(danglingAmbRes.stderr, /both registry\.yaml and project\.yaml/u)

  // Non-directory generated path preserves ENOTDIR rather than silently falling back to pack.yaml.
  const badGenerated = join(dir, 'bad-generated')
  mkdirSync(badGenerated)
  writeFileSync(join(badGenerated, 'project.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n')
  writeFileSync(join(badGenerated, 'pack.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1\nkind: AdapterPack\n')
  writeFileSync(join(badGenerated, 'generated'), 'not a directory\n')
  const badGenRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + badGenerated, '--output', join(dir, 'out-bad-gen', 'service.ts')], { encoding: 'utf8', env })
  assert.equal(badGenRes.status, 1, badGenRes.stdout + badGenRes.stderr)
  assert.match(badGenRes.stderr, /ENOTDIR/u)

  // Permission-denied lookups preserve EACCES instead of treating markers as absent.
  if (process.platform !== 'win32' && process.getuid?.() !== 0) {
    const lockedDir = join(dir, 'locked-dir')
    mkdirSync(lockedDir)
    writeFileSync(join(lockedDir, 'project.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n')
    chmodSync(lockedDir, 0o000)
    try {
      const lockedDirRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + lockedDir, '--output', join(dir, 'out-locked-dir', 'service.ts')], { encoding: 'utf8', env })
      assert.equal(lockedDirRes.status, 1, lockedDirRes.stdout + lockedDirRes.stderr)
      assert.doesNotMatch(lockedDirRes.stderr, /Cannot find bregctl/u)
      assert.match(lockedDirRes.stderr, /EACCES/u)
    } finally {
      chmodSync(lockedDir, 0o755)
    }

    const lockedManifestDir = join(dir, 'locked-manifest')
    mkdirSync(lockedManifestDir)
    const lockedManifest = join(lockedManifestDir, 'project.yaml')
    writeFileSync(lockedManifest, 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n')
    chmodSync(lockedManifest, 0o000)
    try {
      const lockedManifestRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + lockedManifestDir, '--output', join(dir, 'out-locked-manifest', 'service.ts')], { encoding: 'utf8', env })
      assert.equal(lockedManifestRes.status, 1, lockedManifestRes.stdout + lockedManifestRes.stderr)
      assert.doesNotMatch(lockedManifestRes.stderr, /Cannot find bregctl/u)
      assert.match(lockedManifestRes.stderr, /EACCES/u)
    } finally {
      chmodSync(lockedManifest, 0o644)
    }

    const lockedGenerated = join(dir, 'locked-generated')
    mkdirSync(join(lockedGenerated, 'generated'), { recursive: true })
    writeFileSync(join(lockedGenerated, 'project.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n')
    writeFileSync(join(lockedGenerated, 'pack.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1\nkind: AdapterPack\n')
    chmodSync(join(lockedGenerated, 'generated'), 0o000)
    try {
      const lockedGenRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + lockedGenerated, '--output', join(dir, 'out-locked-gen', 'service.ts')], { encoding: 'utf8', env })
      assert.equal(lockedGenRes.status, 1, lockedGenRes.stdout + lockedGenRes.stderr)
      assert.doesNotMatch(lockedGenRes.stderr, /Cannot find adapterctl/u)
      assert.match(lockedGenRes.stderr, /EACCES/u)
    } finally {
      chmodSync(join(lockedGenerated, 'generated'), 0o755)
    }
  }
})

test('project generator: uses valid regular precompiled OpenAPI symlink and falls back to pack.yaml only when generated symlink target is absent', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-openapi-link-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  installLocalPackage(dir, false)
  const manifestText = 'apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\nkind: AdapterProject\n'
  const packText = 'apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1\nkind: AdapterPack\n'
  const invoked = join(dir, 'adapterctl-invoked')
  const stub = join(dir, 'adapterctl')
  writeFileSync(stub, [
    '#!/bin/sh',
    'set -eu',
    'if [ "$1" = --version ]; then printf "adapterctl %s\\n" "$ADAPTER_TEST_VERSION"; exit 0; fi',
    'printf called > "$ADAPTER_INVOKED_FILE"',
    '[ "$1" = compile ] && [ -d "$2" ] && [ "$3" = --output ] || exit 2',
    'cp "$ADAPTER_TEST_OPENAPI" "$4"',
  ].join('\n'), { mode: 0o755 })
  const baseEnv = {
    ...process.env,
    RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'),
    RSTACK_ADAPTERCTL_BIN: stub,
    ADAPTER_TEST_OPENAPI: join(adapterExample, 'generated', 'openapi.json'),
    ADAPTER_TEST_VERSION: version,
    ADAPTER_INVOKED_FILE: invoked,
  }

  // 1. Valid symlink to a regular precompiled OpenAPI file uses the precompiled contract without invoking adapterctl.
  const validLinkProject = join(dir, 'valid-openapi-link')
  mkdirSync(join(validLinkProject, 'generated'), { recursive: true })
  writeFileSync(join(validLinkProject, 'project.yaml'), manifestText)
  writeFileSync(join(validLinkProject, 'pack.yaml'), packText)
  symlinkSync(join(adapterExample, 'generated', 'openapi.json'), join(validLinkProject, 'generated', 'openapi.json'))
  const validLinkOut = join(dir, 'out-valid-link', 'service.ts')
  const validLinkRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + validLinkProject, '--output', validLinkOut], {
    encoding: 'utf8',
    env: { ...baseEnv, RSTACK_ADAPTERCTL_BIN: join(dir, 'missing-adapterctl') },
  })
  assert.equal(validLinkRes.status, 0, validLinkRes.stderr)
  assert.ok(existsSync(join(dir, 'out-valid-link', 'service.tracker.ts')))
  assert.ok(!existsSync(invoked), 'valid precompiled OpenAPI symlink must not invoke adapterctl')

  // 2. Dangling generated/openapi.json symlink whose target is absent falls back to pack.yaml and reaches adapterctl.
  const danglingOpenApiProject = join(dir, 'dangling-openapi-with-pack')
  mkdirSync(join(danglingOpenApiProject, 'generated'), { recursive: true })
  writeFileSync(join(danglingOpenApiProject, 'project.yaml'), manifestText)
  writeFileSync(join(danglingOpenApiProject, 'pack.yaml'), packText)
  symlinkSync(join(dir, 'missing-target-openapi.json'), join(danglingOpenApiProject, 'generated', 'openapi.json'))
  const danglingFallbackOut = join(dir, 'out-dangling-fallback', 'service.ts')
  const danglingFallbackRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + danglingOpenApiProject, '--output', danglingFallbackOut], {
    encoding: 'utf8',
    env: baseEnv,
  })
  assert.equal(danglingFallbackRes.status, 0, danglingFallbackRes.stderr)
  assert.ok(existsSync(invoked), 'dangling generated/openapi.json symlink with pack.yaml must reach adapterctl')
  assert.ok(existsSync(join(dir, 'out-dangling-fallback', 'service.tracker.ts')))

  // 3. Dangling generated directory symlink whose target is absent also falls back to pack.yaml and reaches adapterctl.
  rmSync(invoked, { force: true })
  const danglingGenDirProject = join(dir, 'dangling-generated-dir')
  mkdirSync(danglingGenDirProject)
  writeFileSync(join(danglingGenDirProject, 'project.yaml'), manifestText)
  writeFileSync(join(danglingGenDirProject, 'pack.yaml'), packText)
  symlinkSync(join(dir, 'missing-generated-dir'), join(danglingGenDirProject, 'generated'))
  const danglingGenDirOut = join(dir, 'out-dangling-gendir', 'service.ts')
  const danglingGenDirRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + danglingGenDirProject, '--output', danglingGenDirOut], {
    encoding: 'utf8',
    env: baseEnv,
  })
  assert.equal(danglingGenDirRes.status, 0, danglingGenDirRes.stderr)
  assert.ok(existsSync(invoked), 'dangling generated directory symlink with pack.yaml must reach adapterctl')
  assert.ok(existsSync(join(dir, 'out-dangling-gendir', 'service.tracker.ts')))

  // 4. Dangling generated/openapi.json symlink without pack.yaml reports missing generated contract and pack.yaml.
  rmSync(invoked, { force: true })
  const danglingNoPack = join(dir, 'dangling-openapi-no-pack')
  mkdirSync(join(danglingNoPack, 'generated'), { recursive: true })
  writeFileSync(join(danglingNoPack, 'project.yaml'), manifestText)
  symlinkSync(join(dir, 'missing-target-openapi.json'), join(danglingNoPack, 'generated', 'openapi.json'))
  const danglingNoPackRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + danglingNoPack, '--output', join(dir, 'out-no-pack', 'service.ts')], {
    encoding: 'utf8',
    env: baseEnv,
  })
  assert.equal(danglingNoPackRes.status, 1, danglingNoPackRes.stdout + danglingNoPackRes.stderr)
  assert.match(danglingNoPackRes.stderr, /no generated\/openapi\.json and no pack\.yaml/u)
  assert.ok(!existsSync(invoked))

  // 5. Non-absence symlink diagnostics at generated/openapi.json never fall back to pack.yaml.
  const loopProject = join(dir, 'loop-openapi')
  mkdirSync(join(loopProject, 'generated'), { recursive: true })
  writeFileSync(join(loopProject, 'project.yaml'), manifestText)
  writeFileSync(join(loopProject, 'pack.yaml'), packText)
  symlinkSync(join(loopProject, 'generated', 'loop-b.json'), join(loopProject, 'generated', 'openapi.json'))
  symlinkSync(join(loopProject, 'generated', 'openapi.json'), join(loopProject, 'generated', 'loop-b.json'))
  const loopRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + loopProject, '--output', join(dir, 'out-loop', 'service.ts')], {
    encoding: 'utf8',
    env: baseEnv,
  })
  assert.equal(loopRes.status, 1, loopRes.stdout + loopRes.stderr)
  assert.match(loopRes.stderr, /ELOOP/u)
  assert.ok(!existsSync(invoked), 'ELOOP on generated/openapi.json must not fall back to adapterctl')

  const notDirFile = join(dir, 'plain-file')
  writeFileSync(notDirFile, 'plain\n')
  const targetNotDirProject = join(dir, 'target-notdir-openapi')
  mkdirSync(join(targetNotDirProject, 'generated'), { recursive: true })
  writeFileSync(join(targetNotDirProject, 'project.yaml'), manifestText)
  writeFileSync(join(targetNotDirProject, 'pack.yaml'), packText)
  symlinkSync(join(notDirFile, 'openapi.json'), join(targetNotDirProject, 'generated', 'openapi.json'))
  const targetNotDirRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + targetNotDirProject, '--output', join(dir, 'out-target-notdir', 'service.ts')], {
    encoding: 'utf8',
    env: baseEnv,
  })
  assert.equal(targetNotDirRes.status, 1, targetNotDirRes.stdout + targetNotDirRes.stderr)
  assert.match(targetNotDirRes.stderr, /ENOTDIR/u)
  assert.ok(!existsSync(invoked), 'ENOTDIR on generated/openapi.json target must not fall back to adapterctl')

  const dirTargetProject = join(dir, 'dir-target-openapi')
  mkdirSync(join(dirTargetProject, 'generated'), { recursive: true })
  mkdirSync(join(dir, 'openapi-as-dir'))
  writeFileSync(join(dirTargetProject, 'project.yaml'), manifestText)
  writeFileSync(join(dirTargetProject, 'pack.yaml'), packText)
  symlinkSync(join(dir, 'openapi-as-dir'), join(dirTargetProject, 'generated', 'openapi.json'))
  const dirTargetRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + dirTargetProject, '--output', join(dir, 'out-dir-target', 'service.ts')], {
    encoding: 'utf8',
    env: baseEnv,
  })
  assert.equal(dirTargetRes.status, 1, dirTargetRes.stdout + dirTargetRes.stderr)
  assert.match(dirTargetRes.stderr, /regular file|EISDIR/iu)
  assert.ok(!existsSync(invoked), 'directory target at generated/openapi.json must not fall back to adapterctl')

  if (process.platform !== 'win32') {
    const fifoTarget = join(dir, 'openapi.fifo')
    const mkfifo = spawnSync('mkfifo', [fifoTarget], { encoding: 'utf8' })
    assert.equal(mkfifo.status, 0, mkfifo.stderr)
    const fifoOpenApiProject = join(dir, 'fifo-openapi')
    mkdirSync(join(fifoOpenApiProject, 'generated'), { recursive: true })
    writeFileSync(join(fifoOpenApiProject, 'project.yaml'), manifestText)
    writeFileSync(join(fifoOpenApiProject, 'pack.yaml'), packText)
    symlinkSync(fifoTarget, join(fifoOpenApiProject, 'generated', 'openapi.json'))
    const fifoOpenApiRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + fifoOpenApiProject, '--output', join(dir, 'out-fifo-openapi', 'service.ts')], {
      encoding: 'utf8',
      env: baseEnv,
      timeout: 60_000,
    })
    assert.equal(fifoOpenApiRes.error, undefined, 'symlink-to-FIFO at generated/openapi.json must not block')
    assert.equal(fifoOpenApiRes.status, 1, fifoOpenApiRes.stdout + fifoOpenApiRes.stderr)
    assert.match(fifoOpenApiRes.stderr, /regular file/iu)
    assert.ok(!existsSync(invoked), 'FIFO target at generated/openapi.json must not fall back to adapterctl')
  }

  if (process.platform !== 'win32' && process.getuid?.() !== 0) {
    const lockedTargetParent = join(dir, 'locked-openapi-parent')
    mkdirSync(lockedTargetParent)
    writeFileSync(join(lockedTargetParent, 'openapi.json'), '{}')
    const lockedLinkProject = join(dir, 'locked-link-openapi')
    mkdirSync(join(lockedLinkProject, 'generated'), { recursive: true })
    writeFileSync(join(lockedLinkProject, 'project.yaml'), manifestText)
    writeFileSync(join(lockedLinkProject, 'pack.yaml'), packText)
    symlinkSync(join(lockedTargetParent, 'openapi.json'), join(lockedLinkProject, 'generated', 'openapi.json'))
    chmodSync(lockedTargetParent, 0o000)
    try {
      const lockedLinkRes = spawnSync(process.execPath, [cli, '--register', 'tracker=' + lockedLinkProject, '--output', join(dir, 'out-locked-link', 'service.ts')], {
        encoding: 'utf8',
        env: baseEnv,
      })
      assert.equal(lockedLinkRes.status, 1, lockedLinkRes.stdout + lockedLinkRes.stderr)
      assert.match(lockedLinkRes.stderr, /EACCES/u)
      assert.ok(!existsSync(invoked), 'EACCES on generated/openapi.json target must not fall back to adapterctl')
    } finally {
      chmodSync(lockedTargetParent, 0o755)
    }
  }
})

test('project generator: packed installed package runs generator with yaml and keeps browser build free of yaml/node imports', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-packed-pkg-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const tsc = join(root, 'node_modules/typescript/bin/tsc')
  const stage = join(dir, 'stage')
  mkdirSync(stage)
  for (const file of ['package.json', 'registry-generate.js', 'LICENSE', 'README.md']) {
    cpSync(join(root, file), join(stage, file))
  }
  const browserBuild = spawnSync(process.execPath, [tsc, '-p', join(root, 'tsconfig.browser.json'), '--outDir', join(stage, 'dist')], { encoding: 'utf8' })
  assert.equal(browserBuild.status, 0, browserBuild.stdout + browserBuild.stderr)

  // Verify no browser build artifact imports yaml, manifest-yaml, or node:* modules.
  const browserFiles: string[] = []
  const walk = (current: string) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const full = join(current, entry.name)
      if (entry.isDirectory()) walk(full)
      else browserFiles.push(full)
    }
  }
  walk(join(stage, 'dist'))
  assert.ok(browserFiles.length > 0)
  for (const file of browserFiles) {
    const contents = readFileSync(file, 'utf8')
    assert.doesNotMatch(contents, /(?:from|import)\s+['"](?:yaml|node:|\.?\.\/manifest-yaml)/u, file + ' must not import yaml or node modules')
  }

  const generatorBuild = spawnSync(process.execPath, [tsc, '-p', join(root, 'tsconfig.generator.json'), '--outDir', join(stage, 'dist')], { encoding: 'utf8' })
  assert.equal(generatorBuild.status, 0, generatorBuild.stdout + generatorBuild.stderr)

  const tarballs = join(dir, 'tarballs')
  mkdirSync(tarballs)
  const packPkg = spawnSync('npm', ['pack', stage, '--ignore-scripts', '--pack-destination', tarballs], { encoding: 'utf8' })
  assert.equal(packPkg.status, 0, packPkg.stdout + packPkg.stderr)
  const pkgTgz = join(tarballs, packPkg.stdout.trim().split('\n').at(-1)!)
  const app = join(dir, 'app')
  mkdirSync(app)
  const starter = new URL('../../../products/platform/examples/service-previews/medical-renewal/', import.meta.url)
  for (const file of ['package.json', 'package-lock.json']) {
    cpSync(new URL(file, starter), join(app, file))
  }
  // npm ci can install the exact cached tarballs without registry packuments.
  const { previewClientArchive, stagePreviewClient } = await import(
    new URL('../../../products/platform/scripts/prepare-service-preview-locks.mjs', import.meta.url).href
  )
  await stagePreviewClient(app, await previewClientArchive(pkgTgz), { pin: true })
  const install = spawnSync('npm', ['--prefix', app, 'ci', '--offline', '--ignore-scripts', '--no-audit', '--no-fund'], { encoding: 'utf8' })
  assert.equal(install.status, 0, install.stdout + install.stderr)

  const bin = join(app, 'node_modules', '.bin', 'registry-generate')
  const help = spawnSync(bin, ['--help'], { encoding: 'utf8' })
  assert.equal(help.status, 0, help.stderr)

  const sessionOutput = join(app, 'session.ts')
  for (const [option, value] of [
    ['--session-routes', join(app, 'checked-routes.json')],
    ['--session-route', 'medicalLicences=medical-licences'],
  ]) {
    const refused = spawnSync(bin, [option!, value!, '--output', sessionOutput], { encoding: 'utf8' })
    assert.equal(refused.status, 1)
    assert.match(refused.stderr, /Checked Session route generation is unavailable.*--route-prefix/u)
    assert.doesNotMatch(refused.stderr, /\/issues\/2870/u)
    assert.ok(!existsSync(sessionOutput))
  }

  const project = join(dir, 'explicit-adapter')
  mkdirSync(join(project, 'generated'), { recursive: true })
  writeFileSync(join(project, 'project.yaml'), '{apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1, ? kind: AdapterProject}\n')
  cpSync(join(adapterExample, 'generated', 'openapi.json'), join(project, 'generated', 'openapi.json'))
  const generatedOut = join(app, 'src', 'service.ts')
  const genOk = spawnSync(bin, ['--register', 'tracker=' + project,
    '--products', 'documents,document-generation,booking,notifications', '--output', generatedOut], {
    encoding: 'utf8',
    env: { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'), RSTACK_ADAPTERCTL_BIN: join(dir, 'missing-adapterctl') },
  })
  assert.equal(genOk.status, 0, genOk.stderr)
  assert.ok(existsSync(join(app, 'src', 'service.tracker.ts')))

  const productEntry = join(app, 'src', 'products.ts')
  writeFileSync(productEntry, `
import { createRegistryClient, createRegistryServerClient } from './service.js'
import { Client as BookingClient } from '@registrystack/client/products/booking'
import { Client as DocumentsClient } from '@registrystack/client/products/documents'
import type { DocumentCommands } from '@registrystack/client/tasks'
import { Client as DocumentGenerationClient } from '@registrystack/client/products/document-generation'
import { Client as NotificationsClient } from '@registrystack/client/products/notifications'

const baseUrl = 'https://service.example.invalid'
const page = createRegistryClient({ baseUrl })
const server = createRegistryServerClient({ baseUrl, token: () => 'fixture' })
page.booking satisfies BookingClient
page.documents satisfies DocumentCommands<DocumentsClient>
server.documents satisfies DocumentCommands<DocumentsClient>
server.documentGeneration satisfies DocumentGenerationClient
server.notifications satisfies NotificationsClient
// @ts-expect-error a page cannot submit a notification
void page.notifications
// @ts-expect-error a page cannot generate a document
void page.documentGeneration
// @ts-expect-error the product token is not a JavaScript field
void server['document-generation']
// @ts-expect-error a snake case field is not a JavaScript field
void server.document_generation
`)
  const appSource = join(app, 'src')
  checkServiceTypes(appSource, productEntry, join(appSource, 'out'))
  const call = spawnSync(process.execPath, ['--input-type=module', '-'], {
    encoding: 'utf8', cwd: appSource, input: `
import assert from 'node:assert/strict'
import { createRegistryServerClient } from './out/service.js'
const answers = new Map([
  ['/v1/booking', { projectId: 'appointments', policyRevision: 1, policyDigest: 'fixture' }],
  ['/ready', { status: 'ready', posture: 'development', developmentSettings: [] }],
  ['/v1/document-policies', { items: [] }],
  ['/v1/document-types', { projectVersion: '1', bundleHash: 'fixture', rendererVersion: '1', typstPin: 'fixture', documentTypes: [] }],
])
const server = createRegistryServerClient({
  baseUrl: 'https://service.example.invalid', token: () => 'fixture',
  fetch: async url => Response.json(answers.get(new URL(url).pathname)),
})
assert.equal((await server.booking.call('describeBooking')).data.projectId, 'appointments')
assert.equal((await server.notifications.call('getReady')).data.status, 'ready')
assert.deepEqual((await server.documents.call('listDocumentPolicies')).data.items, [])
assert.deepEqual((await server.documentGeneration.call('getV1DocumentTypes')).data.documentTypes, [])
`,
  })
  assert.equal(call.status, 0, call.stdout + call.stderr)
  const browser = spawnSync(process.execPath, ['--conditions=browser', '--input-type=module', '-'], {
    encoding: 'utf8', cwd: app, input: `
import assert from 'node:assert/strict'
import * as client from '@registrystack/client'
import { Client } from '@registrystack/client/products/booking'
assert.equal(client.booking.Client, Client)
import { Client as Flow } from '@registrystack/client/products/flow'
assert.equal(client.flow.Client, Flow)
for (const id of ['notifications', 'document-generation', 'evidence-oid4vci']) {
  await assert.rejects(import('@registrystack/client/products/' + id), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' })
}
for (const field of ['notifications', 'documentGeneration', 'oid4vci']) assert.ok(!(field in client))
`,
  })
  assert.equal(browser.status, 0, browser.stdout + browser.stderr)
  const browserTypes = join(appSource, 'browser.ts')
  writeFileSync(browserTypes, `
import { Client as Booking } from '@registrystack/client/products/booking'
import { Client as Documents } from '@registrystack/client/products/documents'
// @ts-expect-error Document Generation is server-only
import { Client as Generation } from '@registrystack/client/products/document-generation'
// @ts-expect-error Notifications is server-only
import { Client as Notifications } from '@registrystack/client/products/notifications'
import { Client as Flow } from '@registrystack/client/products/flow'
// @ts-expect-error OID4VCI is server-only
import { Client as Issuer } from '@registrystack/client/products/evidence-oid4vci'
export { Booking, Documents, Flow }
`)
  const checkBrowser = spawnSync(process.execPath, [tsc, '--noEmit', '--strict', '--target', 'ES2023',
    '--module', 'ESNext', '--moduleResolution', 'Bundler', '--customConditions', 'browser', browserTypes],
  { encoding: 'utf8' })
  assert.equal(checkBrowser.status, 0, checkBrowser.stdout + checkBrowser.stderr)

  const packOnly = join(dir, 'pack-only-adapter')
  mkdirSync(packOnly)
  writeFileSync(join(packOnly, 'project.yaml'), '{apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1, ? kind: AdapterProject}\n')
  writeFileSync(join(packOnly, 'pack.yaml'), 'apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1\nkind: AdapterPack\n')
  const adapterStub = join(dir, 'adapterctl')
  writeFileSync(adapterStub, [
    '#!/bin/sh',
    'set -eu',
    '[ "$1" != --version ] || { printf "adapterctl %s\\n" "$ADAPTER_TEST_VERSION"; exit 0; }',
    '[ "$1" = compile ] && [ -d "$2" ] && [ "$3" = --output ] || exit 2',
    'cp "$ADAPTER_TEST_OPENAPI" "$4"',
  ].join('\n'), { mode: 0o755 })
  const handoffOut = join(app, 'handoff', 'service.ts')
  const genHandoff = spawnSync(bin, ['--register', 'tracker=' + packOnly, '--output', handoffOut], {
    encoding: 'utf8',
    env: {
      ...process.env,
      RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'),
      RSTACK_ADAPTERCTL_BIN: adapterStub,
      ADAPTER_TEST_OPENAPI: join(adapterExample, 'generated', 'openapi.json'),
      ADAPTER_TEST_VERSION: version,
    },
  })
  assert.equal(genHandoff.status, 0, genHandoff.stderr)
  assert.ok(existsSync(join(app, 'handoff', 'service.tracker.ts')))

  mkdirSync(join(packOnly, 'generated'))
  symlinkSync(join(dir, 'absent-packed-openapi.json'), join(packOnly, 'generated', 'openapi.json'))
  const danglingHandoffOut = join(app, 'dangling-handoff', 'service.ts')
  const genDanglingHandoff = spawnSync(bin, ['--register', 'tracker=' + packOnly, '--output', danglingHandoffOut], {
    encoding: 'utf8',
    env: {
      ...process.env,
      RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'),
      RSTACK_ADAPTERCTL_BIN: adapterStub,
      ADAPTER_TEST_OPENAPI: join(adapterExample, 'generated', 'openapi.json'),
      ADAPTER_TEST_VERSION: version,
    },
  })
  assert.equal(genDanglingHandoff.status, 0, genDanglingHandoff.stderr)
  assert.ok(existsSync(join(app, 'dangling-handoff', 'service.tracker.ts')))

  const badProject = join(dir, 'bad-adapter')
  mkdirSync(join(badProject, 'generated'), { recursive: true })
  writeFileSync(join(badProject, 'project.yaml'), '{apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1, kind: AdapterProject, ? kind: Other}\n')
  cpSync(join(adapterExample, 'generated', 'openapi.json'), join(badProject, 'generated', 'openapi.json'))
  const genBad = spawnSync(bin, ['--register', 'tracker=' + badProject, '--output', join(app, 'bad', 'service.ts')], {
    encoding: 'utf8',
    env: { ...process.env, RSTACK_BREGCTL_BIN: join(dir, 'missing-bregctl'), RSTACK_ADAPTERCTL_BIN: join(dir, 'missing-adapterctl') },
  })
  assert.equal(genBad.status, 1, genBad.stdout + genBad.stderr)
  assert.match(genBad.stderr, /AdapterProject/u)

  // Exercise the standalone page against installed declarations and the facility project contract.
  const example = join(app, 'facility')
  cpSync(join(root, 'examples/facility'), example, { recursive: true })
  const fixtures = join(example, 'fixtures')
  mkdirSync(fixtures)
  for (const state of ['draft-optional', 'submitted', 'approved', 'applied']) {
    const file = 'proposal-' + state + '.json'
    cpSync(join(root, 'tests/fixtures/tasks', file), join(fixtures, file))
  }
  const { generateFile } = await import('../generate.ts')
  const { generateServiceFile } = await import('../generate-service.ts')
  const source = join(example, 'service.facility.ts')
  generateFile(join(root, '../../products/breg/generated/facility/generated/openapi.json'), source, false, true)
  generateServiceFile({
    registers: { facility: { register: 'breg-facility', authorProfiles: ['facility-correction-author'] } },
    products: [],
  }, join(example, 'service.ts'), false, {
    registers: { facility: { source, import: './service.facility.js' } },
  })
  writeFileSync(join(example, 'lookup.ts'), `
import { createRegistryClient } from './service.js'
const { facility } = createRegistryClient({ baseUrl: '/registry' })
export const byIds = (id: string[]) => facility.proposals.list({ id })
`)
  const compile = spawnSync(process.execPath, [tsc, '--strict', '--target', 'ES2023', '--module', 'ESNext',
    '--moduleResolution', 'Bundler', '--resolveJsonModule', '--declaration', '--emitDeclarationOnly',
    '--outDir', join(dir, 'types'), join(example, 'page.ts'), join(example, 'lookup.ts')], { encoding: 'utf8' })
  assert.equal(compile.status, 0, compile.stdout + compile.stderr)

  // Verify the installed browser entrypoints load without yaml.
  const installedBrowser = await import(join(app, 'node_modules', name, 'dist', 'browser.js'))
  assert.equal(typeof installedBrowser.RegistryError, 'function')
  const installedAdapter = await import(join(app, 'node_modules', name, 'dist', 'generated', 'adapter-dhis2-tracker.js'))
  assert.equal(typeof installedAdapter.Client, 'function')
})
