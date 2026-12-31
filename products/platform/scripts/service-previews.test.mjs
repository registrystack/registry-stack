import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, cp, lstat, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { stageCurrentSourcePreview } from './service-preview-current-source.mjs'
import { stageDocumentsEsignetPreview } from './service-preview-esignet.mjs'
import { devFailure, signInTempPrefix, stageSignInHosts } from './service-preview-shared-sign-in.mjs'
import { freePort, replaceFile } from './service-preview-session-probes.mjs'
import { command, previewPlan, referenceHostFiles } from './test-service-previews.mjs'

test('the five source groups partition the default preview run exactly once', () => {
  const complete = previewPlan()
  const grouped = ['ui', 'review', 'sign-in', 'examples', 'failures'].flatMap(group => {
    const plan = previewPlan('--group=' + group)
    assert.ok(plan.length > 0, group)
    return plan
  })
  assert.deepEqual(grouped.toSorted(), complete.toSorted())
  assert.equal(new Set(grouped).size, grouped.length)
  assert.deepEqual(complete.toSorted(), [
    'built-ui', 'casework-only', 'current-source', 'current-source-esignet', 'dev-ui', 'esignet',
    'examples', 'failed-start', 'function-free', 'rebuild', 'shared-sign-in',
  ])
  assert.deepEqual(previewPlan('--group=review'), ['casework-only', 'current-source', 'current-source-esignet'])
  assert.deepEqual(previewPlan('--casework-only'), ['casework-only'])
  assert.deepEqual(previewPlan('--group=sign-in'), ['esignet', 'shared-sign-in'])
  assert.deepEqual(previewPlan('--group=examples'), ['examples', 'rebuild'])
  assert.ok(!complete.includes('public-functions'))
  assert.deepEqual(previewPlan('--public-functions'), ['public-functions'])
})

test('the canonical macOS fixture socket fits even with a long TMPDIR', () => {
  const parent = '/private/var/folders/ab/0123456789abcdefghijklmnopqrstuvwxyz/T'
  const prefix = signInTempPrefix('darwin', parent)
  assert.ok(prefix.startsWith('/tmp/'))
  // Darwin resolves /tmp to /private/tmp. mkdtemp appends six characters.
  const socket = join('/private', `${prefix}XXXXXX`, 'state', 'a'.repeat(32), 'sign-in.sock')
  assert.ok(Buffer.byteLength(socket) + 1 <= 104)
  assert.equal(signInTempPrefix('darwin', '/private/tmp'), '/private/tmp/rs-sign-in-')
  assert.equal(signInTempPrefix('darwin', '/private/' + 'é'.repeat(20)), prefix)
  assert.ok(signInTempPrefix('linux', '/tmp/owned').startsWith('/tmp/owned/'))
})

async function checkPageCallers(project) {
  const { parse } = createRequire(new URL('../../../clients/typescript/package.json', import.meta.url))('yaml')
  const service = parse(await readFile(join(project, 'service.yaml'), 'utf8'))
  const session = parse(await readFile(join(project, 'session.yaml'), 'utf8'))
  for (const [id, fn] of Object.entries(service.functions)) {
    if (!fn.callers.page) continue
    const page = session.functions.entries[id].callers.page
    assert.deepEqual(page.roles, fn.callers.page.roles ?? [], id)
    assert.ok(page.signIns.length, id)
    for (const kind of page.signIns) assert.ok(session.signIns[kind], kind)
    for (const role of page.roles) {
      assert.ok(page.signIns.some(kind => {
        const signIn = session.signIns[kind]
        return signIn.identityProvider
          ? signIn.roles?.includes(role)
          : signIn.scopes?.includes(session.personRoles?.[role]?.scope)
      }), role)
    }
  }
  return session
}

test('the external Documents preview keeps the declared page roles and sign-ins', async t => {
  const project = await mkdtemp(join(tmpdir(), 'preview-documents-callers-'))
  t.after(() => rm(project, { recursive: true }))
  const example = new URL('../examples/service-previews/business-registration/', import.meta.url)
  await cp(example, project, { recursive: true, filter: path => !path.endsWith('/node_modules') })
  await stageDocumentsEsignetPreview(project, async (file, from, to) => {
    const source = await readFile(file, 'utf8')
    const edited = source.replace(from, to)
    assert.notEqual(edited, source)
    await writeFile(file, edited)
  })
  const session = await checkPageCallers(project)
  assert.deepEqual(session.functions.entries['list-documents'].callers.page,
    { signIns: ['external-applicant'], roles: ['applicant'] })
})

test('the external reviewer preview keeps the staff role on the context function', async t => {
  const project = await mkdtemp(join(tmpdir(), 'preview-reviewer-callers-'))
  t.after(() => rm(project, { recursive: true }))
  for (const dir of ['functions', 'web/public', 'web/src']) await mkdir(join(project, dir), { recursive: true })
  await stageCurrentSourcePreview(project, { eSignet: true, pageAsService: true })
  const session = await checkPageCallers(project)
  assert.deepEqual(session.functions.entries['review-context'].callers.page,
    { signIns: ['esignet-reviewer'], roles: ['staff'] })
})

test('shared sign-in fixtures keep journey principals and appointment access local', async t => {
  const root = await mkdtemp(join(tmpdir(), 'preview-sign-in-'))
  t.after(() => rm(root, { recursive: true }))
  const hosts = await stageSignInHosts(root)
  assert.deepEqual(Object.keys(hosts).sort(), ['otherClient', 'otherProvider', 'permits', 'register'])
  for (const [name, project] of Object.entries(hosts)) {
    const source = path => readFile(join(project, path), 'utf8')
    const plan = await source('dev.yaml')
    const config = await checkPageCallers(project)
    assert.deepEqual(config.functions.entries['register-business'].callers.page,
      { signIns: ['external-registrar'], roles: ['registrar'] })
    assert.deepEqual(config.functions.entries.whoami.callers.page.roles, [])
    const session = await source('session.yaml')
    const registry = await source('project/registry.yaml')
    const journeys = await source('project/tests/journeys.yaml')
    const register = name === 'register'
    if (register) {
      assert.ok(session.includes('clientId: applicant-pages'))
      assert.ok((await source('dev-journeys.yaml')).includes('{{run.signInSubject.external-applicant.applicant}}'))
    }
    const registrar = plan.match(/  registrar:\n    subject: (.+)/u)[1]
    assert.deepEqual([...journeys.matchAll(/principal: (.+)/gu)].map(match => match[1]), [registrar, registrar])
    assert.equal(registrar, register ? '00000000-0000-4000-8000-000000000201' : '00000000-0000-4000-8000-000000000203')
    assert.ok(session.includes(createHash('sha256').update(await source('service.yaml')).digest('hex')))
    assert.ok(session.includes(register ? 'personAudience: urn:example:business-register' : 'personAudience: urn:example:permits'))
    assert.equal(session.includes('clientId: registration-pages'), name !== 'otherClient')
    assert.equal(session.includes('id: https://registrar-id.example.invalid'), name !== 'otherProvider')
    assert.equal(registry.includes('by-company-person'), register)
    assert.equal(plan.includes('/v1/actions/appoint-person'), register)
    assert.equal(plan.includes('/v1/records/appointments:lookup'), register)
  }
})

test('a source group cannot narrow candidate smoke or silently select no previews', () => {
  assert.deepEqual(previewPlan(undefined, true), ['examples'])
  assert.throws(() => previewPlan('--group=ui', true), /source-build/u)
  assert.throws(() => previewPlan('--group=typo'), /Unknown preview group/u)
  assert.deepEqual(previewPlan('--dev-ui', true), ['dev-ui'])
  assert.deepEqual(previewPlan('--current-source-esignet'), ['current-source-esignet'])
})

test('the preview CLI refuses ambiguous or unsupported groups before opening the client archive', () => {
  const script = fileURLToPath(new URL('./test-service-previews.mjs', import.meta.url))
  for (const [options, env, diagnostic] of [
    [['--group=ui', '--built-ui'], {}, /Usage:/u],
    [['--group=toString'], {}, /Unknown preview group/u],
    [['--group=review'], { RSTACK_PREVIEW_INSTALL_ROOT: '/candidate' }, /source-build/u],
  ]) {
    const result = spawnSync(process.execPath, [script, '/rstack', '/browser', '/client.tgz', ...options],
      { env, encoding: 'utf8' })
    assert.equal(result.status, 1)
    assert.match(result.stderr, diagnostic)
  }
})

test('the current-source preview uses the run issuer and a single service inventory', async t => {
  const { parse } = createRequire(new URL('../../../clients/typescript/package.json', import.meta.url))('yaml')
  const project = await mkdtemp(join(tmpdir(), 'preview-current-source-'))
  t.after(() => rm(project, { recursive: true }))
  for (const dir of ['functions', 'web/public', 'web/src']) await mkdir(join(project, dir), { recursive: true })
  await stageCurrentSourcePreview(project)
  const service = parse(await readFile(join(project, 'service.yaml'), 'utf8'))
  const dev = parse(await readFile(join(project, 'dev.yaml'), 'utf8'))
  assert.equal(dev.issuer, 'run')
  assert.equal(Object.hasOwn(dev, 'products'), false)
  assert.deepEqual(service.products, {
    breg: { projects: { breg: { path: 'facility' } } },
    casework: { path: 'review' },
  })
  assert.deepEqual(dev.audiences, { breg: 'urn:example:facility-registry', casework: 'urn:example:facility-review' })
})

test('permit submissions and Casework reviews have separate authority', async () => {
  const { parse } = createRequire(new URL('../../../clients/typescript/package.json', import.meta.url))('yaml')
  const project = new URL('../examples/service-previews/permit-review/', import.meta.url)
  const yaml = async file => parse(await readFile(new URL(file, project), 'utf8'))
  const service = await yaml('service.yaml')
  const dev = await yaml('dev.yaml')
  const register = await yaml('project/registry.yaml')
  const review = await yaml('casework/casework.yaml')
  assert.deepEqual(Object.keys(service.products), ['breg', 'casework'])
  assert.deepEqual(Object.keys(register.actions), ['submit-application'])
  assert.deepEqual(Object.keys(register.accessProfiles), ['permit-applicant', 'permit-reader'])
  assert.equal(dev.bindings, undefined)
  assert.deepEqual(dev.preview.actors.neighbour, {})
  for (const producer of Object.values(review.trustedProducers)) {
    assert.equal(producer.completion, undefined)
    assert.ok(Object.values(service.roles).every(role => !role.accessProfiles.casework?.includes(producer.profile)))
    assert.ok(Object.values(dev.people).every(person => person.subject !== producer.subject))
  }
})

test('the permit page shows the officer every page of the queue, or says that it could not', async () => {
  const nodes = {}
  const node = () => ({
    dataset: {}, children: [], listeners: {}, textContent: '',
    append(...added) { this.children.push(...added) },
    replaceChildren() { this.children = [] },
    addEventListener(name, listener) { this.listeners[name] = listener },
  })
  const task = number => ({ taskId: 'task-' + number, revision: 1 })
  const list = '/registry/casework/v1/review-tasks?queue=permit-officers'
  const pages = {
    [list]: { items: Array.from({ length: 25 }, (_, index) => task(index + 1)), nextCursor: 'second' },
    [list + '&cursor=second']: { items: [task(26)] },
    '/session/me': { claims: { sub: 'officer' } },
  }
  const globals = {
    document: { getElementById: id => nodes[id] ??= node(), createElement: node },
    fetch: async path => {
      const body = path.endsWith('/context') ? {} : pages[path]
      return { status: body ? 200 : 503, json: async () => body }
    },
  }
  const previous = Object.fromEntries(Object.keys(globals).map(name => [name, globalThis[name]]))
  Object.assign(globalThis, globals)
  try {
    await import('../examples/service-previews/permit-review/web/src/page.ts')
    while (!nodes.refresh?.listeners.click) await new Promise(resolve => setImmediate(resolve))
    await nodes.refresh.listeners.click()
    assert.deepEqual(nodes.tasks.children.map(item => item.dataset.taskId),
      Array.from({ length: 26 }, (_, index) => 'task-' + (index + 1)))
    assert.equal(nodes.error.textContent, '')

    delete pages[list + '&cursor=second']
    await nodes.refresh.listeners.click()
    assert.equal(nodes.error.textContent, 'We could not load all tasks. Try again.')

    pages[list] = { items: [] }
    await nodes.refresh.listeners.click()
    assert.equal(nodes.status.textContent, 'No tasks are waiting for review.')
    assert.deepEqual(nodes.tasks.children, [])
  } finally {
    Object.assign(globalThis, previous)
  }
})

test('the lock CLI pins every service preview example to the local client archive', async t => {
  const examples = fileURLToPath(new URL('../examples/service-previews/', import.meta.url))
  const names = []
  for (const entry of await readdir(examples, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue
    const files = await readdir(join(examples, entry.name))
    if (files.includes('package.json')) names.push(entry.name)
  }
  assert.ok(names.includes('delegate-invitation'))
  const root = await mkdtemp(join(tmpdir(), 'preview-locks-'))
  t.after(() => rm(root, { recursive: true }))
  const copies = join(root, 'service-previews')
  const committed = {}
  for (const name of names) {
    await mkdir(join(copies, name), { recursive: true })
    await copyFile(join(examples, name, 'package.json'), join(copies, name, 'package.json'))
    const lock = await readFile(join(examples, name, 'package-lock.json'), 'utf8').catch(error => {
      if (error.code !== 'ENOENT') throw error
      return undefined
    })
    assert.ok(lock, `${name} has no package-lock.json`)
    await writeFile(join(copies, name, 'package-lock.json'), lock)
    committed[name] = JSON.parse(lock)
  }
  const dependencies = committed[names[0]].packages['node_modules/@registrystack/client'].dependencies
  const source = join(root, 'source', 'package')
  await mkdir(source, { recursive: true })
  await writeFile(join(source, 'package.json'), JSON.stringify({
    name: '@registrystack/client', version: '0.0.0-lock-test', dependencies,
  }))
  const archive = join(root, 'client.tgz')
  await command('tar', ['-czf', archive, '-C', join(root, 'source'), 'package'])
  const bytes = await readFile(archive)
  const integrity = 'sha512-' + createHash('sha512').update(bytes).digest('base64')
  const script = fileURLToPath(new URL('./prepare-service-preview-locks.mjs', import.meta.url))
  await command(process.execPath, [script, archive, copies])
  for (const name of names) {
    const lock = JSON.parse(await readFile(join(copies, name, 'package-lock.json'), 'utf8'))
    const client = lock.packages['node_modules/@registrystack/client']
    assert.equal(client.version, '0.0.0-lock-test', name)
    assert.equal(client.integrity, integrity, name)
    const expected = structuredClone(committed[name])
    Object.assign(expected.packages['node_modules/@registrystack/client'],
      { version: client.version, integrity })
    assert.deepEqual(lock, expected, `${name} lock changed beyond the client archive identity`)
    assert.deepEqual(await readFile(join(copies, name, 'registry-preview-client.tgz')), bytes, name)
  }
})

test('a watched source stays intact until the whole edit is ready', async t => {
  const root = await mkdtemp(join(tmpdir(), 'preview-save-'))
  t.after(() => rm(root, { recursive: true }))
  const source = join(root, 'title.txt')
  await writeFile(source, 'original')
  async function* edit() {
    yield 'first'
    assert.equal(await readFile(source, 'utf8'), 'original')
    assert.deepEqual((await readdir(root)).filter(name => !name.startsWith('.')), ['title.txt'])
    yield ' second'
  }
  await replaceFile(source, edit())
  assert.equal(await readFile(source, 'utf8'), 'first second')
  assert.deepEqual(await readdir(root), ['title.txt'])
})

test('a failed dev start reports the tail of each output stream', async () => {
  const script = `
    process.stdout.write('discarded' + 'a'.repeat(5000) + 'output-end')
    process.stderr.write('discarded' + 'b'.repeat(5000) + 'error-end')
    process.exitCode = 1
  `
  await assert.rejects(command(process.execPath, ['-e', script, 'dev', 'start']), error => {
    assert.match(error.message, /dev start failed \(1\)/u)
    const [, stdout, stderr] = error.message.split(/\n(?:stdout|stderr):\n/u)
    assert.equal(Buffer.byteLength(stdout), 4096)
    assert.equal(Buffer.byteLength(stderr), 4096)
    assert.ok(stdout.endsWith('output-end'))
    assert.ok(stderr.endsWith('error-end'))
    assert.doesNotMatch(error.message, /discarded/u)
    return true
  })
})

test('a failed sign-in preview command names its end, class and known cause, never its output', () => {
  const report = message => JSON.stringify({ error: { class: 'operational', message } })
  assert.equal(devFailure('start', { code: 3, stdout: report('/tmp/canary: casework did not become ready; canary') }, 61),
    'rstack dev start failed after 61 s (exit 3; operational; did not become ready).')
  assert.equal(devFailure('start', { code: null, killed: true, signal: 'SIGTERM', stdout: 'canary' }, 240),
    'rstack dev start failed after 240 s (SIGTERM).')
  assert.equal(devFailure('stop', { code: 'ENOENT', stdout: '' }, 0), 'rstack dev stop failed after 0 s (ENOENT).')
  assert.doesNotMatch(devFailure('stop', { code: 1, stdout: report('canary') }, 1), /canary/u)
})

test('a preview port comes from below the range the system gives to other sockets', async () => {
  const ports = await Promise.all(Array.from({ length: 50 }, freePort))
  assert.ok(ports.every(port => port >= 20_000 && port < 32_000))
})

test('the eSignet preview DocumentsProject fixture matches the current project schema', async t => {
  const source = await readFile(new URL('./service-preview-esignet.mjs', import.meta.url), 'utf8')
  const match = source.match(/const documentsProjectFixture = `([^`]*)`/u)
  assert.ok(match, 'service-preview-esignet.mjs must define documentsProjectFixture as a template literal.')
  const fixture = match[1]
  assert.doesNotMatch(fixture, /\$\{/u, 'documentsProjectFixture must stay a static YAML document.')
  const schema = JSON.parse(await readFile(
    new URL('../../documents/generated/project/project.schema.json', import.meta.url), 'utf8',
  ))
  const lines = fixture.split('\n')
  assert.ok(lines.includes(`apiVersion: ${schema.properties.apiVersion.const}`))
  assert.ok(lines.includes(`kind: ${schema.properties.kind.const}`))
  for (const field of schema.$defs.DocumentPolicy.required) {
    assert.ok(
      lines.some(line => line.startsWith(`    ${field}:`)),
      `documentsProjectFixture must declare required DocumentPolicy field ${field}.`,
    )
  }
  const actsAsValues = schema.$defs.ActsAs.oneOf.map(entry => entry.const)
  const custodianValues = schema.$defs.CustodianRule.oneOf.map(entry => entry.const)
  const actsAs = fixture.match(/^    actsAs: ([a-z-]+)$/mu)?.[1]
  const custodian = fixture.match(/^    custodian: ([a-z-]+)$/mu)?.[1]
  assert.ok(actsAsValues.includes(actsAs), `actsAs value ${actsAs} must be admitted by the project schema.`)
  assert.ok(custodianValues.includes(custodian), `custodian value ${custodian} must be admitted by the project schema.`)
  assert.doesNotMatch(fixture, /\brepresented-principal\b|\brepresentedPrincipal(?:Profile|Grants)\b/u)
  if (process.env.RSTACK_DOCUMENTSCTL_BIN) {
    const root = await mkdtemp(join(tmpdir(), 'preview-documents-fixture-'))
    t.after(() => rm(root, { recursive: true }))
    await writeFile(join(root, 'documents.yaml'), fixture)
    const stdout = await command(
      process.env.RSTACK_DOCUMENTSCTL_BIN,
      ['check', root, '--format', 'json'],
    )
    const report = JSON.parse(stdout)
    assert.equal(report.ok, true)
    assert.equal(report.status, 'complete')
    assert.deepEqual(report.diagnostics, [])
  }
})

test('reference host staging list includes migrations.mjs and every local host import', async () => {
  assert.deepEqual(referenceHostFiles, [
    'package.json',
    'package-lock.json',
    'host.mjs',
    'migrations.mjs',
    'store.mjs',
    'static-types.json',
    'egress-fetch.mjs',
  ])
  const hostDir = fileURLToPath(new URL('../../../deploy/examples/business-registration/', import.meta.url))
  for (const name of referenceHostFiles) {
    assert.ok((await lstat(join(hostDir, name))).isFile(), `Expected regular host file ${name}.`)
  }
  const hostSource = await readFile(join(hostDir, 'host.mjs'), 'utf8')
  const localImports = [...hostSource.matchAll(/\bfrom\s+['"]\.\/([^'"]+)['"]/gu)].map(match => match[1])
  assert.ok(localImports.includes('migrations.mjs'))
  for (const imported of localImports) {
    assert.ok(referenceHostFiles.includes(imported), `Missing local host import ${imported} from referenceHostFiles.`)
  }
  const dockerfile = await readFile(join(hostDir, 'Dockerfile'), 'utf8')
  const copiedFiles = [...dockerfile.matchAll(/^COPY\s+(?!--from=)(.+)\s+\.\/$/gmu)]
    .flatMap(match => match[1].split(/\s+/u))
    .filter(name => !name.startsWith('--chmod='))
  assert.deepEqual(new Set(copiedFiles), new Set(referenceHostFiles))
})
