// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomInt, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { copyFile, cp, lstat, mkdir, mkdtemp, readFile, rename, rm, stat, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { promisify } from 'node:util'
import { setTimeout as wait } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { removeClaimAssets } from '../../../deploy/examples/business-registration/tests/claim-config.mjs'
import { previewClientArchive, stagePreviewClient } from './prepare-service-preview-locks.mjs'
import {
  checkGuardianMachineRefusal, checkGuardianReads, guardianStep, prepareGuardianDocument, stageGuardianPreview,
} from './service-preview-guardian.mjs'

const execute = promisify(execFile)

// A free port for a process that listens later. A preview opens many sockets
// before that. The system takes their ports from its own range, so this port
// comes from below it.
export async function freePort() {
  for (let attempt = 0; attempt < 200; attempt++) {
    const listener = createServer()
    try {
      listener.listen(randomInt(20_000, 32_000), '127.0.0.1')
      await once(listener, 'listening')
    } catch (error) {
      if (error.code === 'EADDRINUSE') continue
      throw error
    }
    const { port } = listener.address()
    const closed = once(listener, 'close')
    listener.close()
    await closed
    return port
  }
  throw new Error('No free port between 20000 and 32000.')
}
const example = fileURLToPath(new URL('../examples/service-previews/business-registration/', import.meta.url))
const people = Object.freeze({
  registrar: '00000000-0000-4000-8000-000000000201',
  clerk: '00000000-0000-4000-8000-000000000202',
  officer: '00000000-0000-4000-8000-000000000203',
})
const pickerPeople = Object.freeze(Object.keys(people).sort())

async function command(program, args, { env, cwd, failure = false, timeout = 240_000 } = {}) {
  try {
    const result = await execute(program, args, { env, cwd, timeout, maxBuffer: 4 * 1024 * 1024 })
    return { ...result, code: 0 }
  } catch (error) {
    if (failure && typeof error.code === 'number') {
      return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', code: error.code }
    }
    const report = (() => {
      try {
        return JSON.parse(error.stdout)
      } catch {
        return undefined
      }
    })()
    // Child output can contain local paths and credentials. Keep the probe diagnostic bounded.
    const code = report?.error?.class ?? error.code ?? error.signal ?? 'unknown'
    const message = typeof report?.error?.message === 'string'
      ? ` ${report.error.message.replaceAll(/\/(?:[^ /]+\/)+[^ /]+/gu, '<path>')}`
      : ''
    throw new Error(`${program} ${args[0] ?? ''} failed (${code}).${message}`)
  }
}

function loopback(value) {
  const url = new URL(value)
  assert.equal(url.protocol, 'http:')
  assert.equal(url.hostname, '127.0.0.1')
  assert.ok(url.port)
  assert.equal(url.username, '')
  assert.equal(url.password, '')
  return url
}

function shellQuote(value) {
  return `'${value.replaceAll("'", `'"'"'`)}'`
}

// Stage outside any watched project directory and rename atomically so the
// polling watcher never observes a truncated file or a pre-rename mtime bump.
export async function replaceFile(target, contents, { stagingDir = dirname(target), mode } = {}) {
  const staged = join(stagingDir, `.probe-stage-${process.pid}-${randomUUID()}`)
  await writeFile(staged, contents, { flag: 'wx', ...(mode === undefined ? {} : { mode }) })
  try {
    await rename(staged, target)
  } catch (error) {
    await rm(staged, { force: true }).catch(() => {})
    throw error
  }
}

function summarizeReload(status) {
  const reload = status?.functionReload
  if (!reload) return `status=${status?.status ?? 'unknown'}, functionReload=none`
  const buildError = reload.buildError
    ? `${reload.buildError.file}:${reload.buildError.line}:${String(reload.buildError.message ?? '').replaceAll(/\/(?:[^ /]+\/)+[^ /]+/gu, '<path>')}`
    : 'none'
  return [
    `status=${status.status ?? 'unknown'}`,
    `generation=${reload.generation ?? 'none'}`,
    `pendingGeneration=${reload.pendingGeneration ?? 'none'}`,
    `restartNeeded=${reload.restartNeeded ? 'yes' : 'no'}`,
    `buildError=${buildError}`,
    `startupError=${reload.startupError ? 'yes' : 'no'}`,
  ].join(', ')
}

export async function waitForReloadStatus(readStatus, predicate, reason, { timeoutMs = 25_000, pollMs = 150 } = {}) {
  const deadline = Date.now() + timeoutMs
  let last
  do {
    last = await readStatus()
    if (predicate(last)) return last
    await wait(pollMs)
  } while (Date.now() <= deadline)
  assert.fail(`${reason} (last: ${summarizeReload(last)})`)
}

export async function readCompleteAuditEntries(auditFile) {
  return (await readFile(auditFile, 'utf8')).split('\n').slice(0, -1).filter(Boolean)
    .map(line => JSON.parse(line))
}

export async function waitForAuditEntries(auditFile, predicate, reason, { timeoutMs = 5_000, pollMs = 100 } = {}) {
  const deadline = performance.now() + timeoutMs
  let entries = []
  do {
    try {
      entries = await readCompleteAuditEntries(auditFile)
    } catch (error) {
      if (error.code !== 'ENOENT') throw error
      entries = []
    }
    if (predicate(entries)) return entries
    await wait(pollMs)
  } while (performance.now() < deadline)
  assert.fail(reason)
}

async function writeFixture(project, archive, { pageAsService = false } = {}) {
  await cp(example, project, {
    recursive: true,
    filter: file => file !== join(example, 'node_modules'),
  })
  await removeClaimAssets(project)
  await stagePreviewClient(project, archive, { pin: true })
  await writeFile(join(project, 'dev.yaml'), `# yaml-language-server: $schema=https://id.registrystack.org/schemas/rstack/dev/dev.v1alpha1.schema.json
apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1
kind: RStackDev
issuer: run
audiences:
  businesses: "urn:example:business-register"
people:
  registrar:
    subject: ${people.registrar}
    client: business-registrar
    emailVerified: true
    roles: [registrar]
    claims:
      breg:
        registry_office: central
  clerk:
    subject: ${people.clerk}
    client: business-clerk
    roles: [registrar]
    claims:
      breg:
        registry_office: central
  officer:
    subject: ${people.officer}
    client: business-officer
    roles: [reader]
    claims:
      breg:
        registry_office: central
journeyFile: dev-journeys.yaml
preview:
  page: /
  secrets:
    reload-value: secret:file/reload-value
  actors:
    registrar:
      breg:
        get:
          - /v1/records/businesses
          - "/v1/records/businesses/{recordId}"
    clerk:
      breg:
        get:
          - /v1/records/businesses
          - "/v1/records/businesses/{recordId}"
    officer:
      breg:
        get:
          - /v1/records/businesses
          - "/v1/records/businesses/{recordId}"
`)
  await writeFile(join(project, 'service.yaml'), `apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service:
  manifest: manifest.yaml
  publicService: register-business
products:
  breg:
    projects:
      businesses:
        path: project
ui:
  project: web
  output: dist
functions:
  register-business:
    asCaller: [businesses]
    callers:
      page:
        roles: [registrar]
  session-probe:
    asCaller: [businesses]
    secrets: [reload-value]
${pageAsService ? `    asService:
      role: automation
      products: [businesses]
` : ''}    callers:
      page:
        roles: [registrar]
  machine-session-probe:
    asService:
      role: automation
      products: [businesses]
    callers:
      machine:
        roles: [automation]
roles:
  registrar:
    actorKind: human
    claims: [registry_office]
    accessProfiles:
      breg: [business-registrar]
  reader:
    actorKind: human
    claims: [registry_office]
    accessProfiles:
      breg: [business-registrar]
  automation:
    actorKind: service
    accessProfiles:
      breg: [business-automation]
`)
  const registryFile = join(project, 'project', 'registry.yaml')
  const registry = await readFile(registryFile, 'utf8')
  const humanClients = registry.replace(
    '    requesterClients: [business-registrar]\n',
    '    requesterClients: [business-registrar, business-clerk, business-officer]\n',
  )
  assert.notEqual(humanClients, registry, 'The BReg human-client insertion no longer matches.')
  const withAutomation = humanClients.replace('\nvocabularies:\n', `
  business-automation:
    actorKind: service
    requesterClients: [register-business-functions-caller-automation, register-business-functions-automation]
    label: Business automation
    description: Calls the development function as a machine identity.
    principalClaim: sub
    requiredScopes: ["registry:business:register"]
    permissions:
      records:
        - recordType: business
          operations: [get, list]
          readableFields: [legal-name, registration-number, registering-office, status]
          rowBoundaries: unrestricted

vocabularies:
`)
  assert.notEqual(withAutomation, humanClients, 'The BReg access-profile insertion no longer matches.')
  await writeFile(registryFile, withAutomation)
  const functionDirectory = join(project, 'functions', 'session-probe')
  await mkdir(functionDirectory)
  const fixtureDirectory = join(project, 'fixture')
  await mkdir(fixtureDirectory, { recursive: true, mode: 0o700 })
  await writeFile(join(fixtureDirectory, 'reload-value'), 'revision-one', { mode: 0o600 })
  await writeFile(join(functionDirectory, 'index.ts'), `import { defineFunction } from '../../generated/server.js'

export default defineFunction('session-probe', async (_request, ctx) => {
  const { items } = await ctx.asCaller.businesses.list('business', { accessProfile: 'business-registrar' })
${pageAsService ? `  const service = await ctx.asService.businesses.list('business', { accessProfile: 'business-automation' })
` : ''}  return Response.json({ caller: ctx.caller, records: items.length, ${pageAsService ? 'serviceRecords: service.items.length, ' : ''}codeChanged: false, secretChanged: ctx.secrets['reload-value'] === 'revision-two' })
})
`)
  const machineFunctionDirectory = join(project, 'functions', 'machine-session-probe')
  await mkdir(machineFunctionDirectory)
  await writeFile(join(machineFunctionDirectory, 'index.ts'), `import { defineFunction } from '../../generated/server.js'

export default defineFunction('machine-session-probe', async (_request, ctx) => {
  const { items } = await ctx.asService.businesses.list('business', { accessProfile: 'business-automation' })
  return Response.json({ caller: ctx.caller, records: items.length })
})
`)
  await installPreviewClient(project)
}

async function installPreviewClient(project) {
  await command('npm', ['ci', '--prefix', project, '--ignore-scripts', '--no-audit', '--no-fund'])
}

async function requestJson(context, origin, path) {
  const answer = await context.request.get(new URL(path, origin).href, { failOnStatusCode: false })
  return { status: answer.status(), body: await answer.json().catch(() => null) }
}

async function openPicker(page, origin, expected = pickerPeople) {
  await page.goto(new URL('/session/sign-in?return=%2F', origin).href, { waitUntil: 'domcontentloaded' })
  assert.equal(await page.title(), 'Choose a test person')
  const offered = await page.locator('input[name="identity"]').evaluateAll(inputs =>
    inputs.map(input => input.value).sort())
  assert.deepEqual(offered, expected)
  const offeredNames = (await page.locator('label').allTextContents()).map(name => name.trim()).sort()
  assert.deepEqual(offeredNames, expected)
}

async function signIn(context, origin, alias) {
  const page = await context.newPage()
  await signInPage(page, origin, alias, people)
  return page
}

async function signInPage(page, origin, alias, subjects) {
  await openPicker(page, origin, Object.keys(subjects).sort())
  await page.locator(`input[name="identity"][value="${alias}"]`).check()
  await Promise.all([
    page.waitForURL(url => url.origin === origin.origin && url.pathname === '/'),
    page.getByRole('button', { name: 'Sign in' }).click(),
  ])
  const me = await requestJson(page.context(), origin, '/session/me')
  assert.equal(me.status, 200)
  assert.equal(me.body?.claims?.rstack_dev_actor, alias)
  assert.equal(me.body?.claims?.sub, subjects[alias])
  assert.equal(me.body?.claims?.email, `${alias}@example.invalid`)
  if (alias === 'registrar') assert.equal(me.body?.claims?.email_verified, true)
  else assert.equal(Object.hasOwn(me.body?.claims ?? {}, 'email_verified'), false)
}

export async function generateGuardianActionContract(bregctl, env, project, scratch, run = command) {
  const destinationDir = join(project, 'coordinator', 'generated')
  const destination = join(destinationDir, 'action-contracts.json')
  await rm(destination, { force: true })
  const outside = relative(resolve(project), resolve(scratch))
  assert.ok(
    outside === '..' || outside.startsWith('..' + sep) || isAbsolute(outside),
    'Guardian action contract output directory must stay outside the staged project.',
  )
  const exportRoot = await mkdtemp(join(scratch, 'guardian-actions-'))
  const exportDir = join(exportRoot, 'actions')
  try {
    await run(bregctl, ['generate', 'actions', join(project, 'registry'), '--output', exportDir], { env })
    const exported = join(exportDir, 'generated', 'action-contracts.json')
    let info
    try {
      info = await lstat(exported)
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
    }
    assert.ok(info?.isFile(), 'Guardian action contract export did not write generated/action-contracts.json.')
    await mkdir(destinationDir, { recursive: true })
    await copyFile(exported, destination)
  } catch (error) {
    await rm(destination, { force: true })
    throw error
  } finally {
    await rm(exportRoot, { recursive: true, force: true })
  }
}

export function startGuardian(rstack, globalFlags, env, project) {
  return command(rstack, [...globalFlags, 'dev', 'start', project, '--ttl', '5m', '--format', 'json'], { env, failure: true })
}

export async function callGuardianFunction(rstack, globalFlags, env, project, scratch, { name, role, key, body }) {
  assert.ok(typeof scratch === 'string' && scratch, 'Guardian function scratch directory is required.')
  const outside = relative(resolve(project), resolve(scratch))
  assert.ok(
    outside === '..' || outside.startsWith('..' + sep) || isAbsolute(outside),
    'Guardian function scratch directory must stay outside the staged project.',
  )
  const dir = await mkdtemp(join(scratch, 'guardian-function-'))
  const bodyFile = join(dir, 'body.json')
  try {
    await writeFile(bodyFile, JSON.stringify(body), { mode: 0o600 })
    return await command(
      rstack,
      [...globalFlags, 'function', 'call', name, '--as', role, '--key', key, '--body', bodyFile],
      { env, cwd: project, failure: true },
    )
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

export async function browserGuardianProbe(browser, start, dev, callMachine, delay = wait) {
  let runId
  try {
    const run = await guardianStep('startup', async () => {
      const { code, stdout } = await start()
      const report = JSON.parse(stdout)
      assert.equal(report.status, 'ready')
      assert.match(report.run_id, /^[0-9a-f]{32}$/u)
      // A failed scenario exits 1 but leaves the supervisor running.
      if (code === 0 || (code === 1 && report.scenarios?.some(item => item.result === 'failed'))) {
        runId = report.run_id
      }
      assert.equal(code, 0)
      return report
    })
    const document = await prepareGuardianDocument(dev, run, loopback)
    const operator = await checkGuardianMachineRefusal(dev, run, loopback, document.party, callMachine)
    const page = await guardianStep('page creation', () => browser.newPage())
    try {
      await guardianStep('guardian sign-in', async () => {
        assert.deepEqual(run.signInAs, ['guardian'])
        await signInPage(page, loopback(run.application), 'guardian', { guardian: 'synthetic-guardian' })
      })
      await checkGuardianReads(page, document, delay, operator)
    } finally {
      await guardianStep('page close', () => page.close())
    }
  } finally {
    if (runId) await guardianStep('clean stop', () => dev('stop', runId, '--clean'))
  }
}

async function previewSessionRestarts({ browserModule, project, start, dev, failNextStart, stagingDir, forwarded = false }) {
  const replace = (target, contents, options) => replaceFile(target, contents, { stagingDir, ...options })
  const file = join(project, 'service.yaml')
  const before = await readFile(file, 'utf8')
  let withoutFunctions = before.replace(/^functions:\n[\s\S]*?(?=^roles:\n)/mu, '')
  assert.notEqual(withoutFunctions, before)
  if (forwarded) {
    const port = await freePort()
    await writeFile(join(project, 'web', 'forwarded-preview.mjs'), `import { createServer } from 'node:http'
createServer((_request, response) => {
  response.writeHead(200, { 'Content-Type': 'text/html' })
  response.end('<!doctype html><title>Forwarded Session preview</title>')
}).listen(${port}, '127.0.0.1')
`)
    withoutFunctions = withoutFunctions.replace('  output: dist\n', `  output: dist
  dev:
    command: [node, forwarded-preview.mjs]
    url: http://127.0.0.1:${port}/
`)
  }
  await writeFile(file, withoutFunctions)
  const devFile = join(project, 'dev.yaml')
  const devBefore = await readFile(devFile, 'utf8')
  await writeFile(devFile, devBefore.replace(/  secrets:\n    reload-value: [^\n]+\n/u, ''))
  await writeFile(join(project, 'web', 'src', 'page.ts'), 'document.title = "Session restart"\n')
  const entry = join(project, 'functions', 'session-probe', 'index.ts')
  const source = `import { defineFunction } from '../../generated/server.js'
export default defineFunction('session-probe', async (_request, ctx) => {
  const { items } = await ctx.asCaller.businesses.list('business', { accessProfile: 'business-registrar' })
  return Response.json({ caller: ctx.caller, records: items.length })
})
`
  await writeFile(entry, source)
  const serviceWithFunction = timeout => withoutFunctions.replace('\nroles:\n', `
functions:
  session-probe:
    asCaller: [businesses]
    limits: { timeoutSeconds: ${timeout} }
    callers:
      page:
        roles: [registrar]
roles:
`)

  const { chromium } = await import(pathToFileURL(browserModule).href)
  const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM })
  let run
  try {
    const first = await start(project)
    run = first.run_id
    const origin = loopback(first.application)
    const context = await browser.newContext()
    const page = await signIn(context, origin, 'registrar')
    const call = () => page.evaluate(async key => {
      const response = await fetch('/api/functions/session-probe', {
        method: 'POST', headers: { Accept: 'application/json', 'Idempotency-Key': key, 'Registry-Client': 'page' },
      })
      return { status: response.status, body: await response.json().catch(() => null) }
    }, randomUUID())
    const productPath = '/registry/businesses/v1/records/businesses?accessProfile=business-registrar'
    const assertProductRead = async () => {
      const result = await page.evaluate(async path => {
        const response = await fetch(path, { headers: { Accept: 'application/json', 'Registry-Client': 'page' } })
        return { status: response.status, body: await response.json() }
      }, productPath)
      assert.equal(result.status, 200, 'The same-origin product read must remain available.')
      assert.ok(result.body.items.length > 0)
    }
    const assertFunction = async () => {
      const { status, body } = await call()
      assert.equal(status, 200)
      assert.equal(body.caller.person.claims.rstack_dev_actor, 'registrar')
      assert.ok(body.records > 0, 'The signed product read through the function must succeed.')
    }
    // Session keeps its sessions in the run's database, so the cookie from
    // before a restart still names the person who signed in.
    async function keptAcrossRestart() {
      const kept = await requestJson(context, origin, '/session/me')
      assert.equal(kept.status, 200, 'Session must keep a cookie from before restart.')
      assert.equal(kept.body?.claims?.rstack_dev_actor, 'registrar')
      await assertProductRead()
    }
    async function statusWhen(predicate, reason) {
      return waitForReloadStatus(
        () => dev('status', run),
        status => {
          if (status.status !== 'ready') return false
          assert.equal(status.application, first.application)
          return Boolean(predicate(status.functionReload))
        },
        reason,
      )
    }
    async function published(after, timeout) {
      const status = await statusWhen(
        reload => reload?.generation > after && !reload.restartNeeded && !reload.buildError
          && !reload.startupError && reload.pendingGeneration === undefined,
        `A declaration edit did not publish a ready generation after ${after}.`,
      )
      const runtime = JSON.parse(await readFile(status.runtimeConfigs.session, 'utf8'))
      if (timeout === undefined) {
        assert.equal(runtime.functions, undefined)
        assert.equal(runtime.passCheckListener, undefined)
      } else {
        assert.deepEqual(Object.keys(runtime.functions.entries), ['session-probe'])
        assert.equal(runtime.functions.entries['session-probe'].timeoutSeconds, timeout)
      }
      const generation = status.functionReload.generation
      if (!forwarded) {
        // The built page polls for changes after the gateway publishes. Wait
        // for this generation before the next call or edit can race a reload.
        const script = page.locator(`script[src="/_rstack/reload.js?generation=${generation}"]`)
        await script.waitFor({ state: 'attached' })
        assert.equal(await script.count(), 1)
      }
      return generation
    }

    assert.equal((await call()).status, 404)
    await assertProductRead()

    if (forwarded) {
      assert.equal(await page.title(), 'Forwarded Session preview')
      await replace(entry, `const broken: string = false\n${source}`)
    }
    await replace(file, serviceWithFunction(2))
    if (forwarded) {
      const failed = await statusWhen(
        reload => reload?.generation === 1
          && reload.buildError?.file === 'functions/session-probe/index.ts'
          && /^TS[0-9]{4}$/u.test(reload.buildError.message ?? '')
          && !reload.startupError && reload.pendingGeneration === undefined,
        'The first failed function build did not keep the initial Session generation ready.',
      )
      assert.equal(failed.functionReload.buildError.file, 'functions/session-probe/index.ts')
      assert.equal(failed.runtimeConfigs.session, first.runtimeConfigs.session)
      assert.equal((await requestJson(context, origin, '/session/me')).status, 200)
      assert.equal((await call()).status, 404)
      await assertProductRead()
      await replace(entry, source)
    }
    const added = await published(1, 2)
    await keptAcrossRestart()
    await assertFunction()
    if (forwarded) {
      assert.ok(added >= 3, `Expected a fresh generation after the failed first build, got ${added}.`)
      assert.equal(await page.title(), 'Forwarded Session preview')
      return
    }

    await replace(file, serviceWithFunction(3))
    const limited = await published(added, 3)
    await keptAcrossRestart()
    await assertFunction()

    const hotCode = source.replace('records: items.length', 'records: items.length, codeReloaded: true')
    assert.notEqual(hotCode, source)
    // The built page reloads itself when it sees a new function generation. Wait
    // for that reload before calling from the page, so the call cannot race it.
    const [, hot] = await Promise.all([
      page.waitForEvent('load'),
      replace(entry, hotCode).then(() => published(limited, 3)),
    ])
    assert.equal((await call()).body.codeReloaded, true)
    assert.equal((await requestJson(context, origin, '/session/me')).status, 200)

    await replace(file, serviceWithFunction(0))
    await statusWhen(
      reload => reload?.generation === hot && reload.buildError?.file === 'service.yaml'
        && !reload.startupError && reload.pendingGeneration === undefined,
      'An invalid declaration did not leave the current generation ready.',
    )
    assert.equal((await requestJson(context, origin, '/session/me')).status, 200)
    await assertFunction()

    await replace(failNextStart, '1\n', { mode: 0o600 })
    await replace(file, serviceWithFunction(4))
    const restored = await statusWhen(
      reload => reload?.generation === hot && /previous generation is ready/u.test(reload.buildError?.message ?? '')
        && !reload.startupError && reload.pendingGeneration === undefined,
      'A failed Session launch did not restore the last ready generation.',
    )
    const restoredRuntime = JSON.parse(await readFile(restored.runtimeConfigs.session, 'utf8'))
    assert.equal(restoredRuntime.functions.entries['session-probe'].timeoutSeconds, 3)
    await keptAcrossRestart()
    await assertFunction()
    assert.equal((await call()).body.codeReloaded, true)

    await replace(file, withoutFunctions)
    await published(hot)
    await keptAcrossRestart()
    assert.equal((await call()).status, 404)
    const stopped = await dev('stop', run, '--clean')
    assert.equal(stopped.status, 'stopped')
    run = undefined
    await assert.rejects(fetch(origin, { signal: AbortSignal.timeout(2_000) }), { name: 'TypeError' })
  } finally {
    try {
      await browser.close()
    } finally {
      if (run !== undefined) await dev('stop', run, '--clean')
    }
  }
}

async function browserPageAsServiceProbe(browser, report) {
  assert.equal(report.status, 'ready')
  assert.equal(report.previewActors, undefined)
  assert.deepEqual(report.signInAs, pickerPeople)
  const origin = loopback(report.application)
  const runtimeFile = report.runtimeConfigs?.session
  assert.ok(typeof runtimeFile === 'string' && isAbsolute(runtimeFile))
  const runtime = JSON.parse(await readFile(runtimeFile, 'utf8'))
  const identity = runtime.functions.serviceIdentities.find(entry => entry.role === 'automation')
  assert.deepEqual(identity?.requiredScopes?.businesses, ['registry:business:register'])

  const context = await browser.newContext()
  try {
    const page = await signIn(context, origin, 'registrar')
    const [request, answer] = await Promise.all([
      page.waitForRequest('**/api/functions/session-probe'),
      page.evaluate(async key => {
        const response = await fetch('/api/functions/session-probe', {
          method: 'POST',
          headers: { Accept: 'application/json', 'Idempotency-Key': key, 'Registry-Client': 'page' },
        })
        return { status: response.status, body: await response.json() }
      }, randomUUID()),
    ])
    assert.equal((await request.allHeaders()).authorization, undefined)
    assert.equal(answer.status, 200)
    assert.equal(answer.body?.caller?.kind, 'person')
    assert.equal(answer.body?.caller?.person?.subject, people.registrar)
    assert.equal(answer.body?.caller?.person?.claims?.rstack_dev_actor, 'registrar')
    assert.ok(answer.body?.records >= 1, 'The page function did not complete its asCaller BReg read.')
    assert.ok(answer.body?.serviceRecords >= 1, 'The page function did not complete its asService BReg read.')

    const journal = join(dirname(runtimeFile), 'session-audit.jsonl')
    const serviceToken = record => record.action === 'service-token' && record.serviceRole === 'automation'
      && record.audience === 'urn:example:business-register' && record.expiresAt
    const acceptedRecords = audit => audit.filter(entry => entry.phase === 'response' && entry.record?.outcome === 'ok')
      .map(entry => entry.record)
    const findAdmission = accepted => accepted.find(record => record.action === 'function-admit'
      && record.function === 'session-probe' && record.door === 'cookie'
      && record.callerKind === 'person' && record.via === 'page')
    const findSwaps = (accepted, callId) => accepted.filter(record => record.action === 'function-swap'
      && record.callId === callId && record.module === 'businesses' && record.product === 'breg'
      && record.methodClass === 'read')
    // Session appends the token acquisition audit separately from the checked swap.
    const audit = await waitForAuditEntries(
      journal,
      entries => {
        const accepted = acceptedRecords(entries)
        const admission = findAdmission(accepted)
        if (!admission?.callId || !accepted.some(serviceToken)) return false
        const swaps = findSwaps(accepted, admission.callId)
        return swaps.some(record => record.authority === 'caller')
          && swaps.some(record => record.authority === 'service' && record.serviceRole === 'automation')
      },
      'Session did not audit the admitted page call, automation token, and swaps.',
    )
    const accepted = acceptedRecords(audit)
    const admission = findAdmission(accepted)
    assert.ok(admission?.callId, 'Session did not audit the admitted page call.')
    assert.ok(accepted.some(serviceToken),
      'Session did not audit the automation token for the business registry.')
    const swaps = findSwaps(accepted, admission.callId)
    assert.ok(swaps.some(record => record.authority === 'caller'), 'Session did not audit the caller swap.')
    assert.ok(swaps.some(record => record.authority === 'service' && record.serviceRole === 'automation'),
      'Session did not audit the automation swap for the same page call.')
  } finally {
    await context.close()
  }
}

async function browserSessionProbe(browser, first, second, auditFile) {
  const primary = await browser.newContext()
  const privateWindow = await browser.newContext()
  const countAdmissions = entries => entries
    .filter(entry => entry.phase === 'response' && entry.record?.action === 'function-admit'
      && entry.record?.outcome === 'ok').length
  const successfulAdmissions = async () => countAdmissions(await readCompleteAuditEntries(auditFile))
  const step = async (name, action) => {
    try {
      return await action()
    } catch (error) {
      throw new Error(`${name}: ${error.message}`, { cause: error })
    }
  }
  try {
    const firstPage = await step('first run registrar sign-in', () => signIn(primary, first, 'registrar'))
    const secondPage = await step('second run clerk sign-in', () => signIn(primary, second, 'clerk'))
    const privatePage = await step('private-context officer sign-in', () => signIn(privateWindow, first, 'officer'))

    assert.equal((await requestJson(primary, first, '/session/me')).body?.claims?.rstack_dev_actor, 'registrar')
    assert.equal((await requestJson(primary, second, '/session/me')).body?.claims?.rstack_dev_actor, 'clerk')
    assert.equal((await requestJson(privateWindow, first, '/session/me')).body?.claims?.rstack_dev_actor, 'officer')
    assert.equal(await firstPage.locator('[data-reloaded-page]').count(), 1)

    await step('signed-in page product read', async () => {
      const productRequest = firstPage.waitForRequest(request =>
        new URL(request.url()).pathname === '/registry/businesses/v1/records/businesses')
      const listed = await firstPage.evaluate(async () => {
        const answer = await fetch('/registry/businesses/v1/records/businesses?accessProfile=business-registrar', {
          headers: { Accept: 'application/json', 'Registry-Client': 'page' },
        })
        return { status: answer.status, body: await answer.json() }
      })
      const browserRequest = await productRequest
      assert.equal(listed.status, 200)
      assert.ok(Array.isArray(listed.body?.items) && listed.body.items.length >= 1)
      assert.equal((await browserRequest.allHeaders()).authorization, undefined)
    })

    const admissionsBefore = await successfulAdmissions()
    await step('role refusal does not admit a Session function call', async () => {
      const refused = await privatePage.evaluate(async key => {
        const answer = await fetch('/api/functions/session-probe', {
          method: 'POST',
          headers: { Accept: 'application/json', 'Idempotency-Key': key, 'Registry-Client': 'page' },
        })
        return { status: answer.status, code: (await answer.json()).code }
      }, randomUUID())
      assert.deepEqual(refused, { status: 403, code: 'session.refused' })
      assert.equal(await successfulAdmissions(), admissionsBefore, 'Session must not admit a role-refused call.')
    })

    await step('signed-in page function call', async () => {
      const call = page => page.evaluate(async key => {
        const answer = await fetch('/api/functions/session-probe', {
          method: 'POST',
          headers: { Accept: 'application/json', 'Idempotency-Key': key, 'Registry-Client': 'page' },
        })
        return { status: answer.status, body: await answer.json() }
      }, randomUUID())
      for (const [page, actor] of [[firstPage, 'registrar'], [secondPage, 'clerk']]) {
        const { status, body } = await call(page)
        assert.equal(status, 200)
        assert.equal(body?.caller?.kind, 'person')
        assert.equal(body.caller.person.subject, people[actor])
        assert.equal(body.caller.person.claims.rstack_dev_actor, actor)
        assert.equal(body.caller.person.claims.email, `${actor}@example.invalid`)
        if (actor === 'registrar') assert.equal(body.caller.person.claims.email_verified, true)
        else assert.equal(Object.hasOwn(body.caller.person.claims, 'email_verified'), false)
        assert.ok(body.records >= 1, 'The function did not complete its asCaller BReg read.')
        assert.equal(body.codeChanged, page === firstPage)
        assert.equal(body.secretChanged, page === firstPage)
      }
      await waitForAuditEntries(
        auditFile,
        entries => countAdmissions(entries) === admissionsBefore + 1,
        'Session must record the admitted function call.',
      )
    })

    await step('ordinary page traffic can exceed the public Session burst', async () => {
      const burst = await firstPage.evaluate(async () => {
        const headers = { Accept: 'application/json', 'Registry-Client': 'page' }
        async function repeat(path) {
          const statuses = []
          for (let index = 0; index < 35; index++) {
            const response = await fetch(path, { headers, cache: 'no-store' })
            statuses.push(response.status)
            await response.arrayBuffer()
          }
          return statuses
        }
        return {
          products: await repeat('/registry/businesses/v1/records/businesses'),
          functions: await repeat('/api/functions/session-probe'),
        }
      })
      assert.deepEqual(burst.products, Array(35).fill(200), 'The signed-in product reads should complete.')
      assert.deepEqual(burst.functions, Array(35).fill(200), 'The signed-in function calls should complete.')
    })

    await step('page reads the signed-in person from Session', async () => {
      const identity = await firstPage.evaluate(async () => {
        const retired = await fetch('/_rstack/actor', { headers: { 'Registry-Client': 'page' } })
        const me = await fetch('/session/me')
        const body = await me.json()
        const views = new Map([['registrar', 'register'], ['officer', 'review']])
        const view = views.get(body.claims?.rstack_dev_actor) ?? 'home'
        return { actorStatus: retired.status, status: me.status, body, view }
      })
      assert.deepEqual(identity, {
        actorStatus: 404,
        status: 200,
        view: 'register',
        body: {
          signIn: 'preview',
          actingFor: null,
          claims: {
            sub: people.registrar,
            email: 'registrar@example.invalid',
            email_verified: true,
            rstack_dev_actor: 'registrar',
          },
        },
      })
    })

    await step('first run sign-out', async () => {
      await Promise.all([
        firstPage.waitForURL(url => url.origin === first.origin && url.pathname === '/session/signed-out'),
        firstPage.evaluate(() => {
          const form = document.createElement('form')
          form.method = 'POST'
          form.action = '/session/sign-out'
          document.body.append(form)
          form.submit()
        }),
      ])
    })
    const signedOut = await requestJson(primary, first, '/session/me')
    assert.equal(signedOut.status, 401)
    assert.equal(signedOut.body?.code, 'session.expired')
    assert.equal((await requestJson(primary, second, '/session/me')).body?.claims?.rstack_dev_actor, 'clerk')
    await openPicker(firstPage, first)

    await Promise.all([firstPage.close(), secondPage.close(), privatePage.close()])
  } finally {
    await Promise.all([primary.close(), privateWindow.close()])
  }
}

function reportResults(results) {
  const failures = results.filter(result => result.result === 'failed')
  console.log(JSON.stringify(results))
  assert.equal(failures.length, 0, `${failures.length} Session preview probes failed: ${failures.map(result => result.name).join(', ')}`)
}

async function main() {
  const inputs = process.argv.slice(2)
  const restartOnly = inputs.at(-1) === '--restart-only'
  if (restartOnly) inputs.pop()
  assert.ok(inputs.length === 6 && inputs.every(isAbsolute),
    'Usage: node service-preview-session-probes.mjs /absolute/rstack /absolute/registry-session /absolute/bregctl /absolute/breg /absolute/playwright/index.mjs /absolute/client.tgz [--restart-only]')
  const [rstack, session, bregctl, breg, browserModule, clientTarball] = inputs
  for (const file of [rstack, session, bregctl, breg, browserModule, clientTarball]) {
    assert.ok((await stat(file)).isFile(), `Required probe input is not a file: ${file}`)
  }

  const archive = await previewClientArchive(clientTarball)
  const runtimeLibrary = process.env.REGISTRY_CARGO_RUNTIME_LIBRARY_PATH
  if (process.platform === 'darwin') {
    assert.ok(runtimeLibrary && isAbsolute(runtimeLibrary),
      'REGISTRY_CARGO_RUNTIME_LIBRARY_PATH must name the prepared absolute AWS-LC runtime directory on macOS')
    assert.ok((await stat(runtimeLibrary)).isDirectory(),
      'REGISTRY_CARGO_RUNTIME_LIBRARY_PATH must name a directory')
  }
  const scratch = await mkdtemp(join(tmpdir(), 'rstack-session-probes-'))
  const state = join(scratch, 'state')
  const installRoot = join(scratch, 'install-root')
  const staging = join(scratch, 'staging')
  const firstProject = join(scratch, 'first', 'business-registration')
  const secondProject = join(scratch, 'second', 'business-registration')
  const serviceProject = join(scratch, 'as-service', 'business-registration')
  const restartProject = join(scratch, 'restart', 'business-registration')
  const forwardedProject = join(scratch, 'forwarded', 'business-registration')
  const failNextStart = join(scratch, 'fail-next-session')
  await Promise.all([
    mkdir(dirname(firstProject), { recursive: true, mode: 0o700 }),
    mkdir(dirname(secondProject), { recursive: true, mode: 0o700 }),
    mkdir(dirname(serviceProject), { recursive: true, mode: 0o700 }),
    mkdir(dirname(restartProject), { recursive: true, mode: 0o700 }),
    mkdir(dirname(forwardedProject), { recursive: true, mode: 0o700 }),
    mkdir(state, { mode: 0o700 }),
    mkdir(installRoot, { mode: 0o700 }),
    mkdir(staging, { mode: 0o700 }),
  ])
  await Promise.all([
    writeFixture(restartProject, archive),
    writeFixture(forwardedProject, archive),
    ...(restartOnly ? [] : [writeFixture(firstProject, archive), writeFixture(secondProject, archive),
      writeFixture(serviceProject, archive, { pageAsService: true })]),
  ])

  // macOS removes DYLD_* variables at protected executable boundaries. Carry the
  // prepared Cargo runtime directory through those hops and restore it immediately
  // before the selected source binary starts.
  const bregctlLauncher = join(scratch, 'bregctl-source')
  await writeFile(bregctlLauncher, `#!/usr/bin/env bash
set -euo pipefail
if [[ -n ${shellQuote(runtimeLibrary ?? '')} ]]; then
  export DYLD_FALLBACK_LIBRARY_PATH=${shellQuote(runtimeLibrary ?? '')}"\${DYLD_FALLBACK_LIBRARY_PATH:+:$DYLD_FALLBACK_LIBRARY_PATH}"
fi
exec ${shellQuote(bregctl)} "$@"
`, { mode: 0o700 })

  const env = {
    ...process.env,
    RSTACK_BREGCTL_BIN: bregctlLauncher,
    RSTACK_BREG_BIN: breg,
    RSTACK_SESSION_BIN: session,
    RSTACK_DEV_STATE_DIR: state,
  }
  delete env.RSTACK_DEV_DATABASE_URL
  delete env.RSTACK_DEV_DATABASE_CA
  const sessionLauncher = join(scratch, 'session-for-restarts')
  const occupyListener = join(scratch, 'occupy-session-listener.mjs')
  await writeFile(occupyListener, `import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:net'

const [binary, ...args] = process.argv.slice(2)
const config = JSON.parse(await readFile(args.at(-1), 'utf8'))
const address = new URL('http://' + config.listener.bind)
const blocker = createServer()
blocker.listen(Number(address.port), '127.0.0.1')
await once(blocker, 'listening')
const [exit] = await once(spawn(binary, args, { stdio: 'inherit' }), 'exit')
blocker.close()
process.exitCode = exit ?? 1
`)
  await writeFile(sessionLauncher, `#!/usr/bin/env bash
set -euo pipefail
if [[ "$#" -eq 4 && "$3" == --runtime-config && -f ${shellQuote(failNextStart)} ]]; then
  mv ${shellQuote(failNextStart)} ${shellQuote(failNextStart + '.consumed')}
  exec ${shellQuote(process.execPath)} ${shellQuote(occupyListener)} ${shellQuote(session)} "$@"
fi
exec ${shellQuote(session)} "$@"
`, { mode: 0o700 })
  const globalFlags = ['--install-root', installRoot]
  const runDev = launchEnv => async (...args) => JSON.parse((await command(
    rstack, [...globalFlags, 'dev', ...args, '--format', 'json'], { env: launchEnv },
  )).stdout)
  const dev = runDev(env)
  const restartDev = runDev({ ...env, RSTACK_SESSION_BIN: sessionLauncher })
  const runs = []
  const results = []
  const probe = async (name, action) => {
    try {
      await action()
      results.push({ name, result: 'passed' })
    } catch (error) {
      results.push({ name, result: 'failed', detail: error.message })
    }
  }
  let browser
  let setupComplete = false

  const replace = (target, contents, options) => replaceFile(target, contents, { stagingDir: staging, ...options })
  try {
    await probe('Session declaration restarts keep one origin and restore the last good generation', () =>
      previewSessionRestarts({ browserModule, project: restartProject,
        start: project => restartDev('start', project, '--ttl', '5m'), dev: restartDev, failNextStart, stagingDir: staging }))
    await probe('Forwarded Session pages recover from a failed first function build at the same origin', () =>
      previewSessionRestarts({ browserModule, project: forwardedProject,
        start: project => dev('start', project, '--ttl', '5m'), dev, stagingDir: staging, forwarded: true }))
    setupComplete = true
    if (restartOnly) return results
    const firstReport = await dev('start', firstProject, '--ttl', '5m')
    runs.push(firstReport.run_id)
    const secondReport = await dev('start', secondProject, '--ttl', '5m')
    runs.push(secondReport.run_id)
    const serviceReport = await dev('start', serviceProject, '--ttl', '5m')
    runs.push(serviceReport.run_id)
    const first = loopback(firstReport.application)
    const second = loopback(secondReport.application)
    assert.notEqual(first.origin, second.origin)

    await probe('one application address and no actor addresses', async () => {
      for (const report of [firstReport, secondReport]) {
        assert.equal(report.status, 'ready')
        assert.equal(typeof report.application, 'string')
        assert.equal(report.previewActors, undefined)
      }
    })

    await probe('anonymous page product calls are expired', async () => {
      for (const origin of [first, second]) {
        const answer = await fetch(new URL('/registry/businesses/v1/records/businesses?accessProfile=business-registrar', origin), {
          headers: { Accept: 'application/json', 'Registry-Client': 'page', Origin: origin.origin },
          redirect: 'manual',
          signal: AbortSignal.timeout(8_000),
        })
        assert.equal(answer.status, 401)
        assert.equal((await answer.json()).code, 'session.expired')
      }
    })

    await probe('startup journeys still pass', async () => {
      for (const report of [firstReport, secondReport]) {
        assert.ok(report.scenarios.length >= 1)
        assert.ok(report.scenarios.every(scenario => scenario.result === 'passed'))
      }
    })

    await probe('rstack dev token remains available', async () => {
      const token = await dev('token', firstReport.run_id, '--as', 'registrar')
      assert.ok(token.expires_at > Math.floor(Date.now() / 1000))
      assert.ok(Array.isArray(token.credentials) && token.credentials.length >= 1)
      for (const credential of token.credentials) {
        assert.ok(isAbsolute(credential.header_file))
        assert.equal((await stat(credential.header_file)).mode & 0o077, 0)
      }
    })

    await probe('rstack function call remains available', async () => {
      const called = await command(rstack, [
        ...globalFlags, 'function', 'call', 'machine-session-probe', '--as', 'automation',
      ], { env, cwd: firstProject })
      const answer = JSON.parse(called.stdout)
      assert.equal(answer.caller?.kind, 'service')
      assert.equal(answer.caller?.via, 'machine')
      assert.equal(answer.caller?.role, 'automation')
      assert.ok(answer.records >= 1, 'The machine function did not complete its asService BReg read.')
    })

    await probe('generated Session runtime is development-only', async () => {
      const runtime = firstReport.runtimeConfigs?.session
      assert.ok(typeof runtime === 'string' && isAbsolute(runtime))
      assert.equal((await stat(runtime)).mode & 0o077, 0)
      const checked = await command(session, [
        '--posture', 'production', '--runtime-config', runtime, 'check', '--format', 'json',
      ], { env, failure: true })
      assert.notEqual(checked.code, 0)
      assert.match(checked.stdout + checked.stderr, /platform\.posture\./u)
    })

    const pendingComment = '# This edit leaves the function inventory and limits alone.\n'
    const firstStatusWhen = async (check, failure) => (await waitForReloadStatus(
      () => dev('status', firstReport.run_id),
      status => status.status === 'ready' && Boolean(check(status.functionReload)),
      failure,
    )).functionReload
    let settledFirstGeneration = firstReport.functionReload?.generation ?? 1

    await probe('a pending Session declaration keeps active code, page and secret reloads', async () => {
      const file = join(firstProject, 'service.yaml')
      const before = await readFile(file, 'utf8')
      const changed = pendingComment + before
      const pendingNotice = reload => typeof reload?.restartNeeded === 'string'
        && /service\.yaml changed \(formatting or comments changed\)/u.test(reload.restartNeeded)
        && /running preview still serves the previous declarations/u.test(reload.restartNeeded)
        && reload.restartNeeded.includes('rstack dev stop ' + firstReport.run_id)
      const waitReload = async (expectAdvance, edit) => {
        const reload = await firstStatusWhen(
          current => (expectAdvance ? current?.generation > settledFirstGeneration
            : current?.generation === settledFirstGeneration)
            && pendingNotice(current)
            && current.buildError === undefined
            && current.startupError === undefined
            && current.pendingGeneration === undefined,
          `The preview did not publish a generation after ${edit}.`,
        )
        settledFirstGeneration = reload.generation
      }
      await replace(file, changed)
      await waitReload(false, 'the declaration edit')
      const entry = join(firstProject, 'functions', 'session-probe', 'index.ts')
      const source = await readFile(entry, 'utf8')
      assert.ok(source.includes('codeChanged: false'))
      await replace(entry, source.replace('codeChanged: false', 'codeChanged: true'))
      await waitReload(true, 'the function code edit')
      const page = join(firstProject, 'web', 'public', 'index.html')
      const html = await readFile(page, 'utf8')
      assert.ok(html.includes('</body>'))
      await replace(page, html.replace('</body>', '<p data-reloaded-page>Reloaded preview</p></body>'))
      await waitReload(true, 'the page edit')
      await replace(join(firstProject, 'fixture', 'reload-value'), 'revision-two', { mode: 0o600 })
      await waitReload(true, 'the secret value edit')
    })

    await probe('a malformed pending declaration keeps pinned reloads and unrelated diagnostics', async () => {
      const serviceFile = join(firstProject, 'service.yaml')
      const service = await readFile(serviceFile, 'utf8')
      assert.ok(service.startsWith(pendingComment), 'The valid pending declaration was not present.')
      const original = service.slice(pendingComment.length)
      await replace(serviceFile, original)

      const cleared = await firstStatusWhen(
        reload => reload?.generation >= settledFirstGeneration
          && reload.restartNeeded === undefined
          && reload.buildError === undefined
          && reload.startupError === undefined
          && reload.pendingGeneration === undefined,
        'Restoring the original declaration did not clear its restart notice.',
      )
      const baseGeneration = cleared.generation
      const invalidDeclaration = reload => reload?.buildError?.file === 'service.yaml'
        && Number.isInteger(reload.buildError.line) && reload.buildError.line > 0
        && /^[A-Za-z0-9_.-]+$/u.test(reload.buildError.message)
        && /service\.yaml is invalid/u.test(reload.restartNeeded ?? '')
        && reload.startupError === undefined && reload.pendingGeneration === undefined

      const malformed = original.replace('kind: RStackService', 'kind: [RStackService')
      assert.notEqual(malformed, original, 'The malformed declaration insertion no longer matches.')
      await replace(serviceFile, malformed)
      const malformedStatus = await firstStatusWhen(
        reload => reload?.generation === baseGeneration && invalidDeclaration(reload),
        'The malformed declaration did not produce a safe diagnostic.',
      )
      assert.ok(Number.isInteger(malformedStatus.buildError.line) && malformedStatus.buildError.line > 0)
      assert.match(malformedStatus.buildError.message, /^[A-Za-z0-9_.-]+$/u)

      const entry = join(firstProject, 'functions', 'session-probe', 'index.ts')
      const source = await readFile(entry, 'utf8')
      const changedSource = source
        .replace("ctx.secrets['reload-value'] === 'revision-two'", "ctx.secrets['reload-value'] === 'revision-three'")
        .replace('codeChanged: true,', 'codeChanged: true, malformedPending: true,')
      assert.notEqual(changedSource, source, 'The malformed-pending code edit no longer matches.')
      await replace(entry, changedSource)
      let generation = (await firstStatusWhen(
        reload => reload?.generation > baseGeneration && invalidDeclaration(reload),
        'Function code did not reload through the malformed pending declaration.',
      )).generation

      const page = join(firstProject, 'web', 'public', 'index.html')
      const html = await readFile(page, 'utf8')
      assert.ok(html.includes('</body>'))
      await replace(page, html.replace('</body>', '<p data-malformed-reload>Malformed declaration reload</p></body>'))
      generation = (await firstStatusWhen(
        reload => reload?.generation > generation && invalidDeclaration(reload),
        'The page did not reload through the malformed pending declaration.',
      )).generation

      await replace(join(firstProject, 'fixture', 'reload-value'), 'revision-three', { mode: 0o600 })
      generation = (await firstStatusWhen(
        reload => reload?.generation > generation && invalidDeclaration(reload),
        'The secret value did not reload through the malformed pending declaration.',
      )).generation

      const brokenSource = changedSource + '\nconst broken: = true\n'
      await replace(entry, brokenSource)
      const failed = await firstStatusWhen(
        reload => reload?.generation === generation
          && reload.buildError?.file === 'functions/session-probe/index.ts'
          && /^TS[0-9]{4}$/u.test(reload.buildError.message ?? '')
          && /service\.yaml is invalid/u.test(reload.restartNeeded ?? '')
          && reload.startupError === undefined && reload.pendingGeneration === undefined,
        'The unrelated function build failure was not reported.',
      )
      assert.match(failed.buildError.message, /^TS[0-9]{4}$/u)
      await replace(serviceFile, original)
      const restored = await firstStatusWhen(
        reload => reload?.generation === generation && reload.restartNeeded === undefined
          && reload.buildError?.file === failed.buildError.file
          && reload.buildError?.line === failed.buildError.line
          && reload.buildError?.message === failed.buildError.message
          && reload.startupError === undefined && reload.pendingGeneration === undefined,
        'Restoring service.yaml erased the unrelated build diagnostic.',
      )
      assert.deepEqual(restored.buildError, failed.buildError)

      await replace(entry, changedSource)
      await firstStatusWhen(
        reload => reload?.generation > generation
          && reload.buildError === undefined
          && reload.restartNeeded === undefined
          && reload.startupError === undefined
          && reload.pendingGeneration === undefined,
        'Correcting the function did not resolve its retained build diagnostic.',
      )
    })

    const { chromium } = await import(pathToFileURL(browserModule).href)
    browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM })
    await probe('browser sign-in, functions, sign-out and run isolation', () =>
      browserSessionProbe(browser, first, second, join(dirname(firstReport.logs), 'session-audit.jsonl')))
    await probe('signed-in page function uses scoped service authority through Session', () =>
      browserPageAsServiceProbe(browser, serviceReport))
    await probe('a guardian reads a child document and loses access after revocation', async () => {
      const project = join(scratch, 'guardian')
      await guardianStep('fixture setup', async () => {
        await stageGuardianPreview(project, archive)
        await generateGuardianActionContract(bregctlLauncher, env, project, scratch)
        await installPreviewClient(project)
      })
      await browserGuardianProbe(
        browser,
        () => startGuardian(rstack, globalFlags, env, project),
        dev,
        request => callGuardianFunction(rstack, globalFlags, env, project, scratch, request),
      )
    })
  } finally {
    if (browser) await browser.close().catch(() => {})
    for (const run of runs.reverse()) {
      await dev('stop', run, '--clean').catch(() => {
        results.push({ name: `clean stop ${run.slice(0, 8)}`, result: 'failed', detail: 'The run did not stop cleanly.' })
      })
    }
    if (setupComplete) {
      await rm(scratch, { recursive: true, force: true }).catch(() => {
        results.push({ name: 'remove probe scratch', result: 'failed', detail: 'The owned scratch directory was still busy.' })
      })
    }
  }

  return results
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().then(reportResults).catch(error => {
    console.error(error.message)
    process.exitCode = 1
  })
}
