import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { request } from 'playwright-core'

import { previewClientArchive, stagePreviewClient } from '../../../../products/platform/scripts/prepare-service-preview-locks.mjs'

const exec = promisify(execFile)
const rstack = process.env.RSTACK_TEST_MULTI_PROJECT_BIN
const tarball = process.env.RSTACK_TEST_MULTI_PROJECT_CLIENT
const skip = rstack && tarball ? false : 'requires a source-built rstack and the packaged TypeScript client'
const example = fileURLToPath(new URL('../../../../products/platform/examples/service-previews/business-registration/', import.meta.url))

async function fixture(t, reference = 'outpost') {
  const root = await mkdtemp(join(tmpdir(), 'preview-projects-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const project = join(root, 'project')
  const state = join(root, 'state')
  await mkdir(state, { mode: 0o700 })
  await cp(example, project, { recursive: true, filter: path => path !== join(example, 'node_modules') })
  await cp(join(project, 'project'), join(project, 'outpost'), { recursive: true })
  const service = join(project, 'service.yaml')
  // Keep the registrar fixture independent of the claim form and actor.
  const declaration = (await readFile(service, 'utf8'))
    .replace(/^  claim-business:\n(?:^ {4}.*\n)+/mu, '')
    .replace(/^  (?:claimant|claim-service):\n(?:^ {4}.*\n)+/gmu, '')
    .replace('path: project\n', 'path: project\n      outpost: {path: outpost}\n')
    .replace('asCaller: [businesses]', 'asCaller: [businesses, ' + reference + ']')
    .replace('      breg: [business-registrar]', '      businesses: [business-registrar]\n      outpost: [business-registrar]')
  await writeFile(service, declaration)
  await rm(join(project, 'functions', 'claim-business'), { recursive: true })
  await writeFile(join(project, 'web', 'src', 'page.ts'), 'document.title = "Multi-project preview"\n')
  await writeFile(join(project, 'dev.yaml'), [
    'apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1',
    'kind: RStackDev',
    'issuer: run',
    'audiences: {businesses: "urn:example:businesses", outpost: "urn:example:outpost"}',
    'people:',
    '  registrar:',
    '    subject: 00000000-0000-4000-8000-000000000201',
    '    client: business-registrar',
    '    roles: [registrar]',
    '    claims:',
    '      breg: {registry_office: central}',
    'journeyFile: dev-journeys.yaml',
    'preview:',
    '  page: /',
    '  actors: {registrar: {}}',
    '',
  ].join('\n'))
  const journeys = join(project, 'dev-journeys.yaml')
  await writeFile(journeys, (await readFile(journeys, 'utf8')).split('journeys:\n')[0] + 'journeys: []\n')
  const env = { ...process.env, RSTACK_DEV_STATE_DIR: state }
  delete env.RSTACK_DEV_DATABASE_URL
  delete env.RSTACK_DEV_DATABASE_CA
  const run = (...args) => exec(rstack, ['dev', ...args, '--format', 'json'], { env, timeout: 240_000 })
  return { project, run, env }
}

async function signInRegistrar(t, report) {
  const application = new URL(report.application)
  assert.ok(report.signInAs.includes('registrar'))
  const context = await request.newContext({ timeout: 10_000 })
  t.after(() => context.dispose())
  const chooser = await context.get(application.href)
  assert.equal(chooser.status(), 200)
  const authorize = new URL(chooser.url())
  assert.equal(authorize.hostname, '127.0.0.1')
  assert.equal(authorize.pathname, '/authorize')
  const transaction = /name="transaction" value="([a-zA-Z0-9_-]+)"/u.exec(await chooser.text())?.[1]
  assert.ok(transaction, 'The development sign-in form needs a transaction.')
  const signedIn = await context.post(authorize.href, {
    form: { transaction, identity: 'registrar' },
    headers: { origin: authorize.origin },
  })
  assert.equal(signedIn.status(), 200)
  assert.equal(new URL(signedIn.url()).origin, application.origin)
  const me = await context.get(new URL('/session/me', application).href)
  assert.equal(me.status(), 200)
  assert.equal((await me.json()).claims.rstack_dev_actor, 'registrar')
  return ({ method = 'GET', timeout = 10_000 } = {}) => context.fetch(
    new URL('/api/functions/register-business', application).href,
    { method, timeout, headers: { origin: application.origin, 'registry-client': 'page' } },
  )
}

test('a function can write and read separate BReg projects through their authored references', { skip }, async t => {
  const { project, run } = await fixture(t)
  await stagePreviewClient(project, await previewClientArchive(tarball), { pin: true })
  await exec('npm', ['ci', '--prefix', project, '--ignore-scripts', '--no-audit', '--no-fund'])
  // The function uses the generated clients and the same unique registration
  // number in both projects. Sharing either the runtime or database would fail.
  await writeFile(join(project, 'functions/register-business/index.ts'), [
    "import { defineFunction } from '@registrystack/client/functions'",
    "export default defineFunction('register-business', async (_request, ctx) => {",
    "  const options = { accessProfile: 'business-registrar' } as const",
    "  const registrationNumber = 'BR-PROJECT-01'",
    "  const first = await ctx.asCaller.businesses.invoke('register-business', { legalName: 'First Registry Cooperative', registrationNumber }, { ...options, idempotencyKey: 'project-test-one' })",
    "  const second = await ctx.asCaller.outpost.invoke('register-business', { legalName: 'Second Registry Cooperative', registrationNumber }, { ...options, idempotencyKey: 'project-test-two' })",
    "  const local = await ctx.asCaller.businesses.read('business', first.data.results.business!.recordId, options)",
    "  const other = await ctx.asCaller.outpost.read('business', second.data.results.business!.recordId, options)",
    "  return Response.json([local.data.legalName, other.data.legalName])",
    "})",
    "",
  ].join('\n'))
  let started
  try {
    started = JSON.parse((await run('start', project, '--ttl', '5m')).stdout)
  } catch (error) {
    const report = error.stdout || String(error)
    const logs = /logs kept at ([^"]+)/u.exec(report)?.[1]
    const buildLog = logs && await readFile(join(logs, 'application-preview-build.log'), 'utf8')
      .catch(error => { if (error.code !== 'ENOENT') throw error })
    assert.fail(buildLog ? report + buildLog : report)
  }
  try {
    assert.notEqual(started.products.businesses, started.products.outpost)
    assert.ok(started.products.businesses && started.products.outpost)
    const invoke = await signInRegistrar(t, started)
    const answer = await invoke({ method: 'POST', timeout: 20_000 })
    assert.equal(answer.status(), 200)
    assert.deepEqual(await answer.json(), ['First Registry Cooperative', 'Second Registry Cooperative'])
  } finally {
    const stopped = JSON.parse((await run('stop', started.run_id, '--clean')).stdout)
    assert.equal(stopped.cleaned, true)
  }
})

test('rstack publishes successful function saves and keeps the last good bundle on refusal', { skip }, async t => {
  const { project, run } = await fixture(t)
  await stagePreviewClient(project, await previewClientArchive(tarball), { pin: true })
  await exec('npm', ['ci', '--prefix', project, '--ignore-scripts', '--no-audit', '--no-fund'])
  const source = join(project, 'functions/register-business/index.ts')
  const declaration = join(project, 'service.yaml')
  const initialDeclaration = await readFile(declaration, 'utf8')
  const implementation = label => [
    "import { defineFunction } from '@registrystack/client/functions'",
    "export default defineFunction('register-business', () => {",
    '  return new Response(' + JSON.stringify(label) + ')',
    '})',
  ].join('\n')
  await writeFile(source, implementation('first'))
  const started = JSON.parse((await run('start', project, '--ttl', '5m')).stdout)
  try {
    const invoke = await signInRegistrar(t, started)
    const call = async () => {
      const answer = await invoke()
      assert.equal(answer.status(), 200)
      return answer.text()
    }
    const waitForStatus = async accept => {
      const deadline = performance.now() + 60_000
      while (performance.now() < deadline) {
        const status = JSON.parse((await run('status', started.run_id)).stdout)
        if (accept(status.functionReload)) return status
        await delay(250)
      }
      assert.fail('Function reload status did not reach the expected state.')
    }
    assert.equal(started.functionReload.generation, 1)
    assert.equal(await call(), 'first')
    await writeFile(source, implementation('second'))
    const activated = await waitForStatus(reload => reload?.generation > 1)
    assert.ok(activated.functionReload.lastReload > 0)
    assert.deepEqual(activated.products, started.products)
    assert.equal(await call(), 'second')
    await writeFile(source, implementation('broken').replace('new Response("broken")', ')'))
    const failed = await waitForStatus(reload => reload?.buildError)
    assert.equal(failed.functionReload.generation, activated.functionReload.generation)
    assert.equal(failed.functionReload.buildError.file, 'functions/register-business/index.ts')
    assert.equal(failed.functionReload.buildError.line, 3)
    assert.match(failed.functionReload.buildError.message, /^TS[0-9]+$/u)
    assert.equal(await call(), 'second')
    await writeFile(declaration, initialDeclaration.replace('      page:\n        roles: [registrar]', '      page: {}'))
    const refused = await waitForStatus(reload => reload?.restartNeeded)
    assert.match(refused.functionReload.restartNeeded, /service\.yaml changed \(function register-business changed\)/u)
    assert.ok(refused.functionReload.restartNeeded.includes('rstack dev stop ' + started.run_id))
    assert.equal(refused.functionReload.generation, activated.functionReload.generation)
    assert.equal(await call(), 'second')
  } finally {
    const stopped = JSON.parse((await run('stop', started.run_id, '--clean')).stdout)
    assert.equal(stopped.cleaned, true)
  }
  await writeFile(declaration, initialDeclaration)
  await writeFile(source, implementation('scripted'))
  const scripted = JSON.parse((await run('start', project, '--ttl', '5m', '--no-watch')).stdout)
  try {
    assert.equal(scripted.functionReload.watching, false)
    const invoke = await signInRegistrar(t, scripted)
    await writeFile(source, implementation('unpublished'))
    await delay(1200)
    const response = await invoke()
    assert.deepEqual([response.status(), await response.text()], [200, 'scripted'])
    const status = JSON.parse((await run('status', scripted.run_id)).stdout)
    assert.deepEqual(status.functionReload, { watching: false, generation: 1, lastReload: null })
  } finally {
    const stopped = JSON.parse((await run('stop', scripted.run_id, '--clean')).stdout)
    assert.equal(stopped.cleaned, true)
  }
})

test('a function declaration refuses the BReg kind when the service declares named projects', { skip }, async t => {
  const { project, run } = await fixture(t, 'breg')
  await assert.rejects(run('check', project), error => {
    assert.match(error.stdout, /rstack[.]service[.]function-product-spelling/u)
    assert.match(error.stdout, /businesses/u)
    assert.match(error.stdout, /outpost/u)
    return true
  })
})


test('rstack calls a public-origin preview with no caller file and service clients reach both declared audiences', { skip }, async t => {
  const { project, run, env } = await fixture(t)
  const service = join(project, 'service.yaml')
  const declaration = (await readFile(service, 'utf8'))
    .replace('    asCaller: [businesses, outpost]', '    asService: {role: reader, products: [businesses, outpost]}')
    .replace('    callers:\n      page:\n        roles: [registrar]', '    callers: {machine: {roles: [reader]}}')
    .replace('roles:\n  registrar:', '  diagnostic:\n    callers: {machine: {}}\nroles:\n  reader:\n    actorKind: service\n    accessProfiles: {breg: [business-reader]}\n  registrar:')
  await writeFile(service, declaration)
  for (const directory of ['project', 'outpost']) {
    const file = join(project, directory, 'registry.yaml')
    const registry = await readFile(file, 'utf8')
    await writeFile(file, registry.replace('accessProfiles:\n', [
      'accessProfiles:',
      '  business-reader:',
      '    actorKind: service',
      '    requesterClients: [register-business-functions-reader]',
      '    label: Business reader',
      '    description: Reads registered businesses.',
      '    principalClaim: sub',
      '    requiredScopes: ["registry:business:read"]',
      '    permissions:',
      '      records:',
      '        - recordType: business',
      '          operations: [get, list]',
      '          readableFields: [legal-name, registration-number, registering-office, status]',
      '          rowBoundaries: unrestricted',
      '',
    ].join('\n')))
  }
  await stagePreviewClient(project, await previewClientArchive(tarball), { pin: true })
  await exec('npm', ['ci', '--prefix', project, '--ignore-scripts', '--no-audit', '--no-fund'])
  await mkdir(join(project, 'functions/diagnostic'))
  await writeFile(join(project, 'functions/diagnostic/index.ts'), [
    "import { defineFunction } from '../../generated/server.js'",
    "export default defineFunction('diagnostic', (_request, ctx) => Response.json(ctx.caller))",
  ].join('\n'))
  await writeFile(join(project, 'functions/register-business/index.ts'), [
    "import { defineFunction } from '../../generated/server.js'",
    "export default defineFunction('register-business', async (request, ctx) => {",
    "  const opts = { accessProfile: 'business-reader' } as const",
    "  const first = await ctx.asService.businesses.list('business', opts)",
    "  const second = await ctx.asService.outpost.list('business', opts)",
    "  return Response.json({ caller: ctx.caller, counts: [first.items.length, second.items.length], key: request.headers.get('idempotency-key') })",
    "})",
  ].join('\n'))
  delete env.RSTACK_FUNCTION_CALLER
  let started
  try {
    started = JSON.parse((await run('start', project, '--ttl', '5m', '--public-origin', 'https://preview.example.test')).stdout)
  } catch (error) {
    const report = error.stdout || String(error)
    const logs = /logs kept at ([^"]+)/u.exec(report)?.[1]
    const buildLog = logs && await readFile(join(logs, 'application-preview-build.log'), 'utf8')
      .catch(error => { if (error.code !== 'ENOENT') throw error })
    assert.fail(buildLog ? report + buildLog : report)
  }
  try {
    assert.equal(new URL(started.application).origin, 'https://preview.example.test')
    assert.match(started.previewUpstream, /^http:\/\/127\.0\.0\.1:[1-9][0-9]*$/u)
    const call = (...args) => exec(rstack, ['function', 'call', ...args], { cwd: project, env, timeout: 20_000 })
    const open = await call('diagnostic')
    assert.deepEqual(JSON.parse(open.stdout), { kind: 'service', via: 'machine', role: null, clientId: 'register-business-functions-caller' })
    assert.match(open.stderr, /^Idempotency-Key: diagnostic-[0-9]+\n$/u)
    await assert.rejects(call('diagnostic', '--as', 'reader'), error => error.code === 1 && JSON.parse(error.stdout).code === 'session.refused')
    await assert.rejects(call('register-business'), error => error.code === 1 && JSON.parse(error.stdout).code === 'session.refused')
    const named = await call('register-business', '--as', 'reader')
    const answer = JSON.parse(named.stdout)
    assert.deepEqual(answer.caller, { kind: 'service', via: 'machine', role: 'reader', clientId: 'register-business-functions-caller-reader' })
    assert.equal(answer.counts.length, 2)
    assert.equal(named.stderr, 'Idempotency-Key: ' + answer.key + '\n')
  } finally {
    const stopped = JSON.parse((await run('stop', started.run_id, '--clean')).stdout)
    assert.equal(stopped.cleaned, true)
  }
})
