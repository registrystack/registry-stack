import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const cli = fileURLToPath(new URL('../generate-project.ts', import.meta.url))
const root = fileURLToPath(new URL('../', import.meta.url))
const { name, version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { name: string; version: string }
const fixture = fileURLToPath(new URL('./fixtures/breg-list.openapi.json', import.meta.url))

for (const scenario of ['renamed writable registry', 'two registers', 'missing bregctl', 'failed compile', 'inside package', 'duplicate', 'incompatible package', 'compatible patch',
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
      scenario === 'failed compile' ? 'exit 14' : 'mkdir -p "$5/generated"',
      'cp "$BREG_TEST_OPENAPI" "$5/generated/openapi.json"',
    ].join('\n'), { mode: 0o755 })
    const output = scenario === 'inside package'
      ? fileURLToPath(new URL('../round5-refused.ts', import.meta.url))
      : join(dir, 'app', 'service.ts')
    if (scenario !== 'missing package') {
      const installed = join(dir, 'node_modules', name)
      mkdirSync(installed, { recursive: true })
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
    const failure = {
      'missing bregctl': /bregctl.*PATH.*RSTACK_BREGCTL_BIN/u,
      'failed compile': /bregctl.*compile.*licences.*14/u,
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
      if (scenario === 'renamed writable registry') {
        assert.match(register, /"records\.contact\.patch": \{ input: .*"value"\?: JsonValue/u)
      }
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
        for (const moduleResolution of ['NodeNext', 'Bundler']) {
          writeFileSync(config, JSON.stringify({
            compilerOptions: {
              target: 'ES2023', module: moduleResolution === 'NodeNext' ? 'NodeNext' : 'ESNext',
              moduleResolution, strict: true, types: [],
            },
            files: ['app/service.ts'],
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

function checkServiceTypes(dir: string, entry: string): void {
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
    const check = spawnSync(process.execPath, [tsc, '--noEmit', '-p', config], { encoding: 'utf8' })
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
  writeFileSync(join(dir, 'app', 'check.ts'), `
import { createRegistryClient, createRegistryServerClient } from './service.js'
const page = createRegistryClient({ baseUrl: 'https://registry.example' })
// @ts-expect-error Adapter members are server-only
void page.tracker
const server = createRegistryServerClient({ baseUrl: 'https://registry.example', token: () => 'fixture' })
void server.tracker.call('records-get.person', { path: { record_id: 'p1' } })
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
        data: { recordIdentifier: 'p1', domainData: { org_unit: 'OU-1', tracked_entity_type: 'person' } },
        meta: { datasetIdentifier: 'persons', recordTypeIdentifier: 'person', registryIdentifier: 'dhis2-tracker-registry' },
      })
    },
  })
  assert.equal('tracker' in server, true)
  const answer = await server.tracker.call('records-get.person', { path: { record_id: 'p1' } })
  assert.equal(seenUrl, 'https://registry.example/legacy/v1/records/person/p1')
  assert.equal(answer.data.data.recordIdentifier, 'p1')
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
