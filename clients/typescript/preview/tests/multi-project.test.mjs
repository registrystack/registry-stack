import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cp, mkdir, mkdtemp, readdir, readFile, realpath, rename, rm, stat, writeFile } from 'node:fs/promises'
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
  const installRoot = join(root, 'install')
  await mkdir(state, { mode: 0o700 })
  await mkdir(installRoot, { mode: 0o700 })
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
  const run = (...args) => exec(rstack, ['--install-root', installRoot, 'dev', ...args, '--format', 'json'], { env, timeout: 240_000 })
  return { project, run, env, state }
}

const RUN_ID_PATTERN = /^[a-f0-9]{32}$/u
const SHARED_MIGRATION_SQL = {
  archiveCreate: "CREATE TABLE public.archive_notes (\n  id integer PRIMARY KEY,\n  note text NOT NULL\n);\nINSERT INTO public.archive_notes (id, note) VALUES (1, 'archived');\n",
  ledgerCreate: 'CREATE TABLE public.ledger_items (\n  id integer PRIMARY KEY,\n  label text NOT NULL\n);\n',
  ledgerSeed: "INSERT INTO public.ledger_items (id, label) VALUES (1, 'registered');\n",
}

function subprocessError(label, error) {
  const detail = error?.signal ? 'signal ' + error.signal : 'exit ' + (error?.code ?? 'unknown')
  return new Error(label + ' failed (' + detail + ').')
}

function errorSummary(error, fallback) {
  return error instanceof Error && error.message ? error.message : fallback
}

function parseJsonObject(text) {
  try {
    const parsed = JSON.parse(text)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null
  } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
}

function parseSingleJsonLine(stdout, label) {
  const lines = stdout.trim().split(/\r?\n/u).filter(Boolean)
  assert.equal(lines.length, 1, label + ' --format json must emit a single JSON line.')
  const parsed = parseJsonObject(lines[0])
  assert.ok(parsed, label + ' --format json did not emit valid JSON.')
  return parsed
}

function extractRunId(stdout) {
  if (typeof stdout !== 'string') return null
  const whole = parseJsonObject(stdout)
  if (typeof whole?.run_id === 'string' && RUN_ID_PATTERN.test(whole.run_id)) {
    return whole.run_id
  }
  for (const line of stdout.split(/\r?\n/u)) {
    const trimmed = line.trim()
    if (!trimmed.startsWith('{')) continue
    const parsed = parseJsonObject(trimmed)
    if (typeof parsed?.run_id === 'string' && RUN_ID_PATTERN.test(parsed.run_id)) {
      return parsed.run_id
    }
  }
  return null
}

async function stageProject(project) {
  await stagePreviewClient(project, await previewClientArchive(tarball), { pin: true })
  try {
    await exec('npm', ['ci', '--prefix', project, '--ignore-scripts', '--no-audit', '--no-fund'], { timeout: 120_000 })
  } catch (error) {
    throw subprocessError('npm ci', error)
  }
}

async function runDevStdout(run, ...args) {
  try {
    return (await run(...args)).stdout
  } catch (error) {
    throw subprocessError('rstack dev ' + args[0], error)
  }
}

async function runDevJson(run, ...args) {
  const stdout = await runDevStdout(run, ...args)
  const parsed = parseJsonObject(stdout)
  assert.ok(parsed, 'rstack dev ' + args[0] + ' --format json did not emit valid JSON.')
  return parsed
}

async function stopRunClean(run, runId) {
  const stopped = await runDevJson(run, 'stop', runId, '--clean')
  if (stopped.status !== 'stopped' || stopped.cleaned !== true) {
    throw new Error('rstack dev stop --clean did not report a cleaned stop.')
  }
  return stopped
}

async function runWithCleanup(run, getRunId, body) {
  let result
  let hasPrimaryError = false
  let primaryError
  let cleaned = false
  const stopClean = async runId => {
    const stopped = await stopRunClean(run, runId)
    cleaned = true
    return stopped
  }
  try {
    result = await body({ stopClean })
  } catch (error) {
    hasPrimaryError = true
    primaryError = error
  }
  if (!cleaned) {
    const runId = getRunId()
    if (typeof runId === 'string' && RUN_ID_PATTERN.test(runId)) {
      try {
        await stopRunClean(run, runId)
      } catch (error) {
        const cleanupError = new Error('Cleanup failed: ' + errorSummary(error, 'rstack dev stop --clean failed.'))
        if (hasPrimaryError) {
          throw new AggregateError(
            [primaryError, cleanupError],
            errorSummary(primaryError, 'Test failed.') + ' (' + cleanupError.message + ')',
          )
        }
        throw cleanupError
      }
    }
  }
  if (hasPrimaryError) throw primaryError
  return result
}

// The watcher reads a source at any time, so a run in progress gets each edit
// whole. A plain write empties the file first.
async function replaceFile(path, contents) {
  const staged = path + '.tmp'
  await writeFile(staged, contents)
  await rename(staged, path)
}

async function waitForStatus(run, runId, accept, timeoutMs = 60_000) {
  const deadline = performance.now() + timeoutMs
  while (performance.now() < deadline) {
    const status = await runDevJson(run, 'status', runId)
    if (accept(status.functionReload)) return status
    await delay(250)
  }
  assert.fail('Function reload status did not reach the expected state.')
}

const sha256Hex = value => createHash('sha256').update(value, 'utf8').digest('hex')

function postgresNames(service, connection) {
  const qualified = service + '/' + connection
  const prefix = qualified.slice(0, 43).replace(/[^A-Za-z0-9]/gu, '_')
  const stem = prefix + '_' + sha256Hex(qualified).slice(0, 16)
  return { database: 'db_' + stem, role: 'rw_' + stem }
}

const functionContainerName = (runId, connection) => 'rstack-dev-' + runId + '-function-' + connection

const parseConnectionLogLines = logText => logText
  .split(/\r?\n/u)
  .map(line => line.trim())
  .filter(line => line.startsWith('Connection '))

async function runDocker(...args) {
  try {
    return (await exec('docker', args, { timeout: 20_000 })).stdout
  } catch (error) {
    throw subprocessError('docker ' + args[0], error)
  }
}

async function psqlQuery(container, database, sql) {
  return (await runDocker(
    'exec', container,
    'psql', '-X', '-A', '-t', '-q', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', database, '-c', sql,
  )).trim()
}

function readMigrationLedger(container, database) {
  return psqlQuery(
    container,
    database,
    'SELECT version, name, sha256, applied_at IS NOT NULL FROM public.registry_migrations ORDER BY version;',
  )
}

async function assertRunCleanedUp({ runId, canonicalState, connections, reason }) {
  assert.equal(
    (await runDocker('ps', '-aq', '--filter', 'label=org.registrystack.rstack.dev-run=' + runId)).trim(),
    '',
    reason + ' must remove all containers labelled for this run.',
  )
  for (const connection of connections) {
    const container = functionContainerName(runId, connection)
    assert.equal(
      (await runDocker('ps', '-aq', '--filter', 'name=^/' + container + '$')).trim(),
      '',
      reason + ' must remove the disposable container for ' + connection + '.',
    )
  }
  assert.equal(
    (await runDocker('volume', 'ls', '-q', '--filter', 'label=org.registrystack.rstack.state-root=' + canonicalState)).trim(),
    '',
    reason + ' must remove the managed volume for this state root.',
  )
  await assert.rejects(stat(join(canonicalState, runId)), { code: 'ENOENT' })
  const stateEntries = await readdir(canonicalState, { withFileTypes: true })
  assert.ok(
    !stateEntries.some(entry => entry.isDirectory() && entry.name.startsWith('development-project-')),
    reason + ' must not retain a development project state directory.',
  )
  assert.ok(
    !stateEntries.some(entry => RUN_ID_PATTERN.test(entry.name)),
    reason + ' must not retain a run directory.',
  )
}

async function migrationFixture(t, { ledgerExtra = {} } = {}) {
  const { project, run, state } = await fixture(t)
  const canonicalState = await realpath(state)
  const archiveMigrations = join(project, 'migrations', 'archive')
  const ledgerMigrations = join(project, 'migrations', 'ledger')
  await mkdir(archiveMigrations, { recursive: true })
  await mkdir(ledgerMigrations, { recursive: true })

  await writeFile(join(archiveMigrations, '0001_create_notes.sql'), SHARED_MIGRATION_SQL.archiveCreate)
  await writeFile(join(ledgerMigrations, '0001_create_items.sql'), SHARED_MIGRATION_SQL.ledgerCreate)
  for (const [fileName, sql] of Object.entries(ledgerExtra)) {
    await writeFile(join(ledgerMigrations, fileName), sql)
  }

  const service = join(project, 'service.yaml')
  const declaration = (await readFile(service, 'utf8'))
    .replace('functions:\n', [
      'connections:',
      '  archive:',
      '    kind: postgres',
      '    migrations: migrations/archive',
      '  ledger:',
      '    kind: postgres',
      '    migrations: migrations/ledger',
      'functions:',
      '',
    ].join('\n'))
    .replace('    asCaller: [businesses, outpost]\n', '    asCaller: [businesses, outpost]\n    connections: [ledger]\n')
  assert.ok(
    declaration.includes('migrations: migrations/archive') && declaration.includes('connections: [ledger]'),
    'Service declaration must include both used and unused PostgreSQL connections.',
  )
  await writeFile(service, declaration)

  await writeFile(join(project, 'functions/register-business/index.ts'), [
    "import { defineFunction } from '@registrystack/client/functions'",
    "export default defineFunction('register-business', (_request, ctx) => {",
    '  const connections = Object.keys(ctx.connections).sort()',
    '  return Response.json({',
    '    connections,',
    '    hasLedger: Boolean(ctx.connections.ledger.database) && ctx.connections.ledger.ssl.rejectUnauthorized === true,',
    "    hasArchive: Object.hasOwn(ctx.connections, 'archive'),",
    '  })',
    '})',
    '',
  ].join('\n'))
  await stageProject(project)
  return { project, run, canonicalState, archiveMigrations }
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
  await stageProject(project)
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
  await stageProject(project)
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
    const pollStatus = accept => waitForStatus(run, started.run_id, accept)
    assert.equal(started.functionReload.generation, 1)
    assert.equal(await call(), 'first')
    await replaceFile(source, implementation('second'))
    const activated = await pollStatus(reload => reload?.generation > 1)
    assert.ok(activated.functionReload.lastReload > 0)
    assert.deepEqual(activated.products, started.products)
    assert.equal(await call(), 'second')
    await replaceFile(source, implementation('broken').replace('new Response("broken")', ')'))
    const failed = await pollStatus(reload => reload?.buildError)
    assert.equal(failed.functionReload.generation, activated.functionReload.generation)
    assert.equal(failed.functionReload.buildError.file, 'functions/register-business/index.ts')
    assert.equal(failed.functionReload.buildError.line, 3)
    assert.match(failed.functionReload.buildError.message, /^TS[0-9]+$/u)
    assert.equal(await call(), 'second')
    await replaceFile(declaration, initialDeclaration.replace('      page:\n        roles: [registrar]', '      page: {}'))
    const refused = await pollStatus(reload => reload?.restartNeeded)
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
    await replaceFile(source, implementation('unpublished'))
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
    .replace('roles:\n  registrar:', '  diagnostic:\n    callers: {machine: {}}\nroles:\n  reader:\n    actorKind: service\n    accessProfiles: {businesses: [business-reader], outpost: [business-reader]}\n  registrar:')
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
  await stageProject(project)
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

test('rstack migrates declared used and unused PostgreSQL connections on start, flags migration edits for restart, and cleans containers on stop', { skip }, async t => {
  const { project, run, canonicalState, archiveMigrations } = await migrationFixture(t, {
    ledgerExtra: { '0002_seed_items.sql': SHARED_MIGRATION_SQL.ledgerSeed },
  })

  let runId = null
  await runWithCleanup(run, () => runId, async ({ stopClean }) => {
    let startStdout
    try {
      startStdout = (await run('start', project, '--ttl', '5m')).stdout
    } catch (error) {
      runId = extractRunId(error?.stdout)
      throw subprocessError('rstack dev start', error)
    }
    runId = extractRunId(startStdout)
    const started = parseSingleJsonLine(startStdout, 'rstack dev start')
    assert.equal(started.status, 'ready')
    assert.match(started.run_id, RUN_ID_PATTERN)
    assert.equal(typeof started.logs, 'string')
    assert.ok(
      !startStdout.includes('Connection archive:') && !startStdout.includes('Connection ledger:'),
      'Per-connection migration lines must stay out of JSON stdout.',
    )

    const ledgerContainer = functionContainerName(started.run_id, 'ledger')
    const archiveContainer = functionContainerName(started.run_id, 'archive')
    const ledgerDb = postgresNames('register-business', 'ledger')
    const archiveDb = postgresNames('register-business', 'archive')

    assert.equal(started.functionReload.watching, true)
    assert.equal(started.functionReload.generation, 1)

    const supervisorLog = await readFile(join(started.logs, 'supervisor.log'), 'utf8')
    assert.deepEqual(parseConnectionLogLines(supervisorLog), [
      'Connection archive: migrations at version 0001, 1 applied now.',
      'Connection ledger: migrations at version 0002, 2 applied now.',
    ])

    const expectedResponse = { connections: ['ledger'], hasLedger: true, hasArchive: false }
    const invoke = await signInRegistrar(t, started)
    const initialAnswer = await invoke()
    assert.equal(initialAnswer.status(), 200)
    assert.deepEqual(await initialAnswer.json(), expectedResponse)

    const runningContainers = (await runDocker(
      'ps', '--format', '{{.Names}}', '--filter', 'label=org.registrystack.rstack.dev-run=' + started.run_id,
    )).trim().split('\n').filter(Boolean)
    assert.ok(runningContainers.includes(ledgerContainer), 'Expected a running disposable container for ledger.')
    assert.ok(runningContainers.includes(archiveContainer), 'Expected a running disposable container for archive.')

    assert.equal(
      await psqlQuery(ledgerContainer, ledgerDb.database, 'SELECT id, label FROM public.ledger_items ORDER BY id;'),
      '1|registered',
    )
    assert.equal(
      await psqlQuery(
        ledgerContainer,
        ledgerDb.database,
        "SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'ledger_items';",
      ),
      ledgerDb.role,
    )
    assert.equal(
      await readMigrationLedger(ledgerContainer, ledgerDb.database),
      [
        '1|0001_create_items.sql|' + sha256Hex(SHARED_MIGRATION_SQL.ledgerCreate) + '|t',
        '2|0002_seed_items.sql|' + sha256Hex(SHARED_MIGRATION_SQL.ledgerSeed) + '|t',
      ].join('\n'),
    )

    const expectedArchiveLedger = '1|0001_create_notes.sql|' + sha256Hex(SHARED_MIGRATION_SQL.archiveCreate) + '|t'
    assert.equal(
      await psqlQuery(archiveContainer, archiveDb.database, 'SELECT id, note FROM public.archive_notes ORDER BY id;'),
      '1|archived',
    )
    assert.equal(
      await psqlQuery(
        archiveContainer,
        archiveDb.database,
        "SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'archive_notes';",
      ),
      archiveDb.role,
    )
    assert.equal(
      await readMigrationLedger(archiveContainer, archiveDb.database),
      expectedArchiveLedger,
    )

    await writeFile(
      join(archiveMigrations, '0002_add_note.sql'),
      "INSERT INTO public.archive_notes (id, note) VALUES (2, 'not-applied-live');\n",
    )
    const flagged = await waitForStatus(run, started.run_id, reload => reload?.restartNeeded, 20_000)
    assert.equal(
      flagged.functionReload.restartNeeded,
      'restart needed: migration files changed. Migrations apply only when the run starts, so rebuilding stays paused until you stop and start the run, even if you revert the edit.',
    )
    assert.equal(flagged.functionReload.generation, started.functionReload.generation)
    assert.equal(flagged.functionReload.lastReload, null)

    const liveAnswer = await invoke()
    assert.equal(liveAnswer.status(), 200)
    assert.deepEqual(await liveAnswer.json(), expectedResponse)

    assert.equal(
      await psqlQuery(archiveContainer, archiveDb.database, 'SELECT id, note FROM public.archive_notes ORDER BY id;'),
      '1|archived',
    )
    assert.equal(
      await readMigrationLedger(archiveContainer, archiveDb.database),
      expectedArchiveLedger,
    )

    const stopped = await stopClean(started.run_id)
    assert.equal(stopped.status, 'stopped')
    assert.equal(stopped.cleaned, true)
    await assertRunCleanedUp({
      runId: started.run_id,
      canonicalState,
      connections: ['ledger', 'archive'],
      reason: 'stop --clean',
    })
  })
})

test('rstack refuses startup on a second connection migration failure before run.mjs, retains earlier logs, and cleans up automatically', { skip }, async t => {
  const failingSql = [
    "INSERT INTO public.ledger_items (id, label) VALUES (99, 'synthetic-ledger-input-value');",
    "SELECT 'synthetic-driver-input-value'::integer;",
    '',
  ].join('\n')
  const { project, run, canonicalState } = await migrationFixture(t, {
    ledgerExtra: { '0002_fail_items.sql': failingSql },
  })

  // Replace the installed preview runtime with a marker probe so any start past
  // the failing migration is caught without leaving a listener behind.
  const marker = join(project, 'observed-startup.json')
  const runtime = join(project, 'node_modules', '@registrystack', 'client', 'preview', 'run.mjs')
  assert.ok((await stat(runtime)).isFile(), 'The installed preview runtime is missing.')
  await writeFile(runtime, [
    "import { writeFileSync } from 'node:fs'",
    'writeFileSync(' + JSON.stringify(marker) + ', JSON.stringify({ started: true }), { flag: \'wx\', mode: 0o600 })',
    "throw new Error('Preview runtime must not start after a migration failure.')",
    '',
  ].join('\n'))

  let unexpectedRunId = null
  await runWithCleanup(run, () => unexpectedRunId, async () => {
    let exitCode = 0
    let exitSignal = null
    let startStdout = ''
    let startStderr = ''
    try {
      const completed = await run('start', project, '--ttl', '5m')
      startStdout = completed.stdout
      startStderr = completed.stderr
      unexpectedRunId = extractRunId(startStdout)
    } catch (error) {
      if (typeof error?.code !== 'number' && !error?.signal) throw error
      exitCode = error.code ?? null
      exitSignal = error.signal ?? null
      startStdout = typeof error.stdout === 'string' ? error.stdout : ''
      startStderr = typeof error.stderr === 'string' ? error.stderr : ''
      unexpectedRunId = extractRunId(startStdout)
    }

    assert.equal(exitSignal, null, 'rstack dev start must exit normally on migration refusal, not by signal.')
    assert.equal(exitCode, 1, 'rstack dev start must exit with domain code 1 on migration SQL failure.')

    const report = parseSingleJsonLine(startStdout, 'rstack dev start')
    assert.equal(report.schema_version, 'registry.rstack.error.v1')
    assert.equal(report.status, 'refused')
    assert.equal(report.error?.class, 'domain')
    assert.equal(typeof report.error?.message, 'string')
    assert.equal(report.run_id, undefined, 'Failed startup must not leave a run requiring recovery.')
    assert.equal(report.recovery, undefined)
    for (const key of ['application', 'preview', 'products', 'database']) {
      assert.equal(report[key], undefined)
    }
    assert.doesNotMatch(startStdout, /[a-z][a-z0-9+.-]*:\/\//iu, 'Refusal must not disclose a URL.')
    assert.ok(
      !startStdout.includes('Connection archive:') && !startStdout.includes('Connection ledger:'),
      'Per-connection migration lines must stay out of JSON stdout.',
    )

    const failedEntries = await readdir(join(canonicalState, 'failed'))
    assert.equal(failedEntries.length, 1, 'Expected one failed run log directory.')
    const [failedRunId] = failedEntries
    assert.match(failedRunId, RUN_ID_PATTERN)

    const keptLogs = join(canonicalState, 'failed', failedRunId, 'logs')
    const expectedSuffix = '; logs kept at ' + keptLogs
    const message = report.error.message
    assert.equal(message.split('; logs kept at ').length - 1, 1, 'Expected one kept-logs suffix.')
    assert.ok(message.endsWith(expectedSuffix), 'Migration failure must keep the exact kept-logs suffix after the code.')
    const throughCode = message.slice(0, -expectedSuffix.length)
    const expectedCode = '(migrations.failed)'
    assert.equal(throughCode, 'Migration 0002_fail_items.sql for connection ledger failed. ' + expectedCode)
    assert.equal(throughCode.split(expectedCode).length - 1, 1)
    assert.equal(message.split(expectedCode).length - 1, 1)
    assert.ok(!throughCode.includes('/') && !throughCode.includes('\\'), 'Migration text before suffix must not name paths.')
    assert.ok(!throughCode.includes('rstack-dev-'), 'Migration text before suffix must not name containers.')
    assert.ok(!/cabundleref|cabundlekey|relay/iu.test(throughCode), 'Migration text must not name deployment keys or relay.')

    const supervisorLog = await readFile(join(keptLogs, 'supervisor.log'), 'utf8')
    assert.deepEqual(parseConnectionLogLines(supervisorLog), [
      'Connection archive: migrations at version 0001, 1 applied now.',
    ])

    for (const forbidden of [
      'INSERT INTO',
      "SELECT '",
      '::integer',
      'ledger_items',
      'synthetic-ledger-input-value',
      'synthetic-driver-input-value',
      '22P02',
    ]) {
      for (const [surface, content] of [
        ['error message', message],
        ['stdout', startStdout],
        ['stderr', startStderr],
        ['supervisor log', supervisorLog],
      ]) {
        assert.ok(!content.includes(forbidden), surface + ' must not disclose raw SQL, driver detail, or input values.')
      }
    }

    await assert.rejects(stat(marker), { code: 'ENOENT' })
    await assert.rejects(stat(join(keptLogs, 'application-runtime.log')), { code: 'ENOENT' })
    await assert.rejects(stat(join(keptLogs, 'session-runtime.log')), { code: 'ENOENT' })

    await assertRunCleanedUp({
      runId: failedRunId,
      canonicalState,
      connections: ['ledger', 'archive'],
      reason: 'Failed startup cleanup',
    })
  })
})

test('runWithCleanup surfaces cleanup failures, preserves both causes, and marks cleaned only after stop succeeds', async () => {
  const runId = '0123456789abcdef0123456789abcdef'
  const stopArgs = ['stop', runId, '--clean']
  const failingRun = calls => async (...args) => {
    calls.push(args)
    throw Object.assign(new Error('synthetic stop failure'), { code: 1 })
  }

  const cleanupOnlyCalls = []
  await assert.rejects(
    runWithCleanup(failingRun(cleanupOnlyCalls), () => runId, async () => 'completed'),
    error => {
      assert.ok(error instanceof Error)
      assert.equal(error.message, 'Cleanup failed: rstack dev stop failed (exit 1).')
      return true
    },
  )
  assert.deepEqual(cleanupOnlyCalls, [stopArgs])

  const combinedCalls = []
  const primaryError = new Error('Primary body failure.')
  await assert.rejects(
    runWithCleanup(failingRun(combinedCalls), () => runId, async () => {
      throw primaryError
    }),
    error => {
      assert.ok(error instanceof AggregateError)
      assert.equal(error.errors.length, 2)
      assert.equal(error.errors[0], primaryError)
      assert.ok(error.errors[1] instanceof Error)
      assert.equal(error.errors[1].message, 'Cleanup failed: rstack dev stop failed (exit 1).')
      assert.equal(error.message, 'Primary body failure. (Cleanup failed: rstack dev stop failed (exit 1).)')
      return true
    },
  )
  assert.deepEqual(combinedCalls, [stopArgs])

  const retryCalls = []
  const failFirstStopRun = async (...args) => {
    retryCalls.push(args)
    if (retryCalls.length === 1) {
      throw Object.assign(new Error('synthetic first stop failure'), { code: 1 })
    }
    return { stdout: JSON.stringify({ status: 'stopped', cleaned: true }) }
  }
  await assert.rejects(
    runWithCleanup(failFirstStopRun, () => runId, async ({ stopClean }) => {
      await stopClean(runId)
    }),
    error => {
      assert.ok(error instanceof Error)
      assert.equal(error.message, 'rstack dev stop failed (exit 1).')
      return true
    },
  )
  assert.deepEqual(retryCalls, [stopArgs, stopArgs])

  const postStopCalls = []
  const postStopError = new Error('Post-stop check failed.')
  const okStopRun = async (...args) => {
    postStopCalls.push(args)
    return { stdout: JSON.stringify({ status: 'stopped', cleaned: true }) }
  }
  await assert.rejects(
    runWithCleanup(okStopRun, () => runId, async ({ stopClean }) => {
      const stopped = await stopClean(runId)
      assert.equal(stopped.status, 'stopped')
      assert.equal(stopped.cleaned, true)
      throw postStopError
    }),
    error => error === postStopError,
  )
  assert.deepEqual(postStopCalls, [stopArgs])
})
