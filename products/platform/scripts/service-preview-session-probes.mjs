// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { cp, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join } from 'node:path'
import { promisify } from 'node:util'
import { setTimeout as wait } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { previewClientArchive, stagePreviewClient } from './prepare-service-preview-locks.mjs'

const execute = promisify(execFile)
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

async function writeFixture(project, archive, { pageAsService = false } = {}) {
  await cp(example, project, {
    recursive: true,
    filter: file => file !== join(example, 'node_modules'),
  })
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
    roles: [registrar]
    claims:
      breg:
        registry_office: central
journeyFile: dev-journeys.yaml
preview:
  page: /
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
    display:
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
  await writeFile(join(functionDirectory, 'index.ts'), `import { defineFunction } from '../../generated/server.js'

export default defineFunction('session-probe', async (_request, ctx) => {
  const { items } = await ctx.asCaller.businesses.list('business', { accessProfile: 'business-registrar' })
  return Response.json({ caller: ctx.caller, records: items.length })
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
  await command('npm', ['ci', '--prefix', project, '--ignore-scripts', '--no-audit', '--no-fund'])
}

async function requestJson(context, origin, path) {
  const answer = await context.request.get(new URL(path, origin).href, { failOnStatusCode: false })
  return { status: answer.status(), body: await answer.json().catch(() => null) }
}

async function openPicker(page, origin) {
  await page.goto(new URL('/session/sign-in?return=%2F', origin).href, { waitUntil: 'domcontentloaded' })
  assert.equal(await page.title(), 'Choose a test person')
  const offered = await page.locator('input[name="identity"]').evaluateAll(inputs =>
    inputs.map(input => input.value).sort())
  assert.deepEqual(offered, pickerPeople)
  const offeredNames = (await page.locator('label').allTextContents()).map(name => name.trim()).sort()
  assert.deepEqual(offeredNames, pickerPeople)
}

async function signIn(context, origin, alias) {
  const page = await context.newPage()
  await openPicker(page, origin)
  await page.locator(`input[name="identity"][value="${alias}"]`).check()
  await Promise.all([
    page.waitForURL(url => url.origin === origin.origin && url.pathname === '/'),
    page.getByRole('button', { name: 'Sign in' }).click(),
  ])
  const me = await requestJson(context, origin, '/session/me')
  assert.equal(me.status, 200)
  assert.equal(me.body?.claims?.rstack_dev_actor, alias)
  assert.equal(me.body?.claims?.sub, people[alias])
  return page
}

async function browserSessionProbe(browser, first, second) {
  const primary = await browser.newContext()
  const privateWindow = await browser.newContext()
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

    await step('signed-in page function call', async () => {
      const functionResult = await firstPage.evaluate(async key => {
        const answer = await fetch('/api/functions/session-probe', {
          method: 'POST',
          headers: { Accept: 'application/json', 'Idempotency-Key': key, 'Registry-Client': 'page' },
        })
        return { status: answer.status, body: await answer.json() }
      }, randomUUID())
      assert.equal(functionResult.status, 200)
      assert.equal(functionResult.body?.caller?.kind, 'person')
      assert.equal(functionResult.body?.caller?.person?.subject, people.registrar)
      assert.equal(functionResult.body?.caller?.person?.claims?.rstack_dev_actor, 'registrar')
      assert.ok(functionResult.body?.records >= 1, 'The function did not complete its asCaller BReg read.')
    })

    await step('retired actor route', async () => {
      const retired = await firstPage.evaluate(async () => {
        const answer = await fetch('/_rstack/actor', { headers: { 'Registry-Client': 'page' } })
        return answer.status
      })
      assert.equal(retired, 404)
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
    assert.equal((await requestJson(primary, first, '/session/me')).status, 401)
    assert.equal((await requestJson(primary, second, '/session/me')).body?.claims?.rstack_dev_actor, 'clerk')
    await openPicker(firstPage, first)

    await Promise.all([firstPage.close(), secondPage.close(), privatePage.close()])
  } finally {
    await Promise.all([primary.close(), privateWindow.close()])
  }
}

async function main() {
  const inputs = process.argv.slice(2)
  assert.ok(inputs.length === 6 && inputs.every(isAbsolute),
    'Usage: node service-preview-session-probes.mjs /absolute/rstack /absolute/registry-session /absolute/bregctl /absolute/breg /absolute/playwright/index.mjs /absolute/client.tgz')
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
  const firstProject = join(scratch, 'first', 'business-registration')
  const secondProject = join(scratch, 'second', 'business-registration')
  const compatibilityProject = join(scratch, 'compatibility', 'business-registration')
  await Promise.all([
    mkdir(dirname(firstProject), { recursive: true, mode: 0o700 }),
    mkdir(dirname(secondProject), { recursive: true, mode: 0o700 }),
    mkdir(dirname(compatibilityProject), { recursive: true, mode: 0o700 }),
    mkdir(state, { mode: 0o700 }),
    mkdir(installRoot, { mode: 0o700 }),
  ])
  await Promise.all([
    writeFixture(firstProject, archive),
    writeFixture(secondProject, archive),
    writeFixture(compatibilityProject, archive, { pageAsService: true }),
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
  const globalFlags = ['--install-root', installRoot]
  const dev = async (...args) => JSON.parse((await command(
    rstack, [...globalFlags, 'dev', ...args, '--format', 'json'], { env },
  )).stdout)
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

  try {
    const firstReport = await dev('start', firstProject, '--ttl', '5m')
    runs.push(firstReport.run_id)
    const secondReport = await dev('start', secondProject, '--ttl', '5m')
    runs.push(secondReport.run_id)
    const compatibilityReport = await dev('start', compatibilityProject, '--ttl', '5m')
    runs.push(compatibilityReport.run_id)
    setupComplete = true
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

    await probe('page asService preview stays on the compatibility path', async () => {
      assert.equal(compatibilityReport.status, 'ready')
      assert.deepEqual(Object.keys(compatibilityReport.previewActors ?? {}).sort(), pickerPeople)
      assert.equal(
        compatibilityReport.previewSignInNotice,
        'This preview uses actor addresses because page function session-probe uses service authority.',
      )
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

    await probe('function declaration edits keep the previous Session generation', async () => {
      const file = join(firstProject, 'service.yaml')
      const before = await readFile(file, 'utf8')
      const changed = before.replace('\n  session-probe:\n', '\n  session-probe:\n    limits: { timeoutSeconds: 3 }\n')
      assert.notEqual(changed, before, 'The fixture no longer contains the page function.')
      await writeFile(file, changed)
      const deadline = Date.now() + 8_000
      do {
        const status = await dev('status', firstReport.run_id)
        const reload = status.functionReload
        if (reload?.restartNeeded) {
          assert.match(reload.restartNeeded, /service\.yaml changed \(session-probe limits changed\)/u)
          assert.match(reload.restartNeeded, /running preview still serves the previous declarations/u)
          assert.ok(reload.restartNeeded.includes('rstack dev stop ' + firstReport.run_id))
          assert.equal(reload.generation, 1)
          return
        }
        await wait(150)
      } while (Date.now() <= deadline)
      assert.fail('The Session preview did not report that its declarations need a restart.')
    })

    const { chromium } = await import(pathToFileURL(browserModule).href)
    browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM })
    await probe('browser sign-in, functions, sign-out and run isolation', () =>
      browserSessionProbe(browser, first, second))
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

  const failures = results.filter(result => result.result === 'failed')
  console.log(JSON.stringify(results))
  assert.equal(failures.length, 0, `${failures.length} Session preview probes failed: ${failures.map(result => result.name).join(', ')}`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    console.error(error.message)
    process.exitCode = 1
  })
}
