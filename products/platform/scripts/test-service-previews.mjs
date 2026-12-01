import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { cp, mkdtemp, mkdir, open, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join } from 'node:path'
import { promisify } from 'node:util'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { previewClientArchive, stagePreviewClient } from './prepare-service-preview-locks.mjs'
import { editAfterBuild, editBeforeCapture, failedStart } from './service-preview-supervisor-probes.mjs'

const execute = promisify(execFile)
const sourceExamples = fileURLToPath(new URL('../examples/service-previews/', import.meta.url))
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu

async function command(program, args, env = process.env) {
  try {
    const { stdout } = await execute(program, args, { env, timeout: 240_000 })
    return stdout
  } catch (error) {
    // Child diagnostics may contain developer-local values. Keep the driver output bounded.
    throw new Error(`${program} ${args.slice(0, 2).join(' ')} failed (${error.code ?? error.signal}).`)
  }
}

async function treeDigest(root) {
  const digest = createHash('sha256')
  async function visit(relative) {
    const entries = await readdir(join(root, relative), { withFileTypes: true })
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      // npm's installed dependencies include bin symlinks. Fingerprint the inputs and lockfile.
      if (relative === '' && entry.name === 'node_modules') continue
      const file = join(relative, entry.name)
      digest.update(JSON.stringify(file))
      if (entry.isDirectory()) await visit(file)
      else {
        assert.ok(entry.isFile(), `Example has a non-regular entry at ${file}.`)
        digest.update(await readFile(join(root, file)))
      }
    }
  }
  await visit('')
  return digest.digest('hex')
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

async function readPrivateOrigin(marker) {
  const file = await open(marker, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const info = await file.stat()
    assert.ok(info.isFile(), 'The private function origin marker must be a regular file.')
    assert.equal(info.mode & 0o077, 0)
    const buffer = Buffer.alloc(129)
    let length = 0
    while (length < buffer.length) {
      const { bytesRead } = await file.read(buffer, length, buffer.length - length)
      if (bytesRead === 0) break
      length += bytesRead
    }
    assert.ok(length < buffer.length, 'The private function origin marker exceeds 128 bytes.')
    return loopback(buffer.toString('utf8', 0, length).trim())
  } finally {
    await file.close()
  }
}

function registryUrl(origin, id, type, profile, recordId = '') {
  const url = new URL(`/registry/${id}/v1/records/${type}${recordId ? `/${recordId}` : ''}`, origin)
  url.searchParams.set('accessProfile', profile)
  return url
}

async function registryGet(url) {
  const response = await fetch(url, {
    headers: { Accept: 'application/json', 'Registry-Client': 'page' },
    signal: AbortSignal.timeout(8_000),
    redirect: 'error',
  })
  assert.equal(response.status, 200, 'The same-origin BReg read failed.')
  return response.json()
}

async function renewal(page, url) {
  assert.equal(url.pathname, '/check.html')
  const listUrl = registryUrl(url, 'licences', 'licences', 'licence-holder')
  async function licence() {
    const { items } = await registryGet(listUrl)
    assert.equal(items.length, 1)
    assert.match(items[0].recordId, uuid)
    return items[0]
  }
  const before = await licence()
  assert.equal(before.revisionId, '1')
  assert.equal(before.domainData.licenceNumber, 'MED-2026-001')
  assert.equal(before.domainData.expiresOn, '2027-06-30')

  const calls = []
  const routeErrors = []
  await page.route('**/api/functions/renew', async route => {
    try {
      const request = route.request()
      const headers = await request.allHeaders()
      const response = await route.fetch({ timeout: 8_000 })
      calls.push({
        body: request.postDataJSON(),
        key: headers['idempotency-key'],
        authorization: Boolean(headers.authorization),
        method: request.method(),
        status: response.status(),
      })
      if (calls.length === 1) {
        await response.body()
        await route.abort('failed')
      } else {
        await route.fulfill({ response })
      }
    } catch {
      routeErrors.push('The browser driver could not forward the renewal request.')
      await route.abort('failed').catch(() => routeErrors.push('The renewal route was closed.'))
    }
  })

  await page.goto(url.href)
  await page.getByRole('heading', { name: 'Check your answers' }).waitFor()
  await page.getByText('MED-2026-001', { exact: true }).waitFor()
  await page.locator('time[datetime="2027-06-30"]').waitFor()
  await page.getByRole('button', { name: 'Renew licence' }).click()
  await page.getByRole('alert').getByText('We could not tell whether your licence was renewed.').waitFor()

  assert.deepEqual(routeErrors, [])
  const committed = await licence()
  assert.equal(committed.recordId, before.recordId)
  assert.equal(committed.revisionId, '2')
  assert.equal(committed.domainData.expiresOn, '2028-06-30')
  assert.equal(committed.domainData.renewableUntil, '2031-06-30')

  await page.getByRole('button', { name: 'Renew licence' }).click()
  await page.waitForURL('**/confirmation.html')
  await page.getByRole('heading', { name: 'Licence renewed' }).waitFor()
  await page.locator('time[datetime="2028-06-30"]').waitFor()
  await page.reload()
  await page.locator('time[datetime="2028-06-30"]').waitFor()
  const after = await licence()
  assert.deepEqual(after, committed, 'Retry must recover the committed Record.')
  assert.deepEqual(routeErrors, [])
  assert.equal(calls.length, 2)
  assert.ok(calls[0].key)
  assert.deepEqual(calls[1].body, calls[0].body)
  assert.equal(calls[1].key, calls[0].key)
  assert.equal(calls[0].body.licenceId, before.recordId)
  assert.equal(calls[0].body.reviewedExpiresOn, '2027-06-30')
  for (const call of calls) {
    assert.equal(call.authorization, false)
    assert.equal(call.method, 'POST')
    assert.ok(call.status >= 200 && call.status < 300)
  }
  return { revisions: [before, committed, after].map(record => Number(record.revisionId)) }
}

async function business(page, url, expectedName = 'Harbour Bicycle Cooperative') {
  assert.equal(url.pathname, '/')
  const legalName = 'Harbour Bicycle Cooperative'
  const registrationNumber = 'BR-BROWSER-2026-001'
  const listUrl = registryUrl(url, 'businesses', 'businesses', 'business-registrar')
  const matching = async () => {
    const { items } = await registryGet(listUrl)
    assert.ok(items.some(record => record.domainData.registrationNumber === 'BR-STARTUP-2026-001'))
    return items.filter(record => record.domainData.registrationNumber === registrationNumber)
  }
  assert.equal((await matching()).length, 0)
  await page.goto(url.href)
  await page.getByRole('heading', { name: 'Register a business' }).waitFor()
  await page.getByLabel('Business name').fill(legalName)
  await page.getByLabel('Registration number').fill(registrationNumber)
  await page.getByRole('button', { name: 'Register business' }).click()
  await page.getByRole('heading', { name: 'Business registered' }).waitFor()
  await page.getByText(expectedName, { exact: true }).waitFor()
  await page.getByText(registrationNumber, { exact: true }).waitFor()
  const recordId = (await page.locator('#record-id').textContent())?.trim()
  assert.match(recordId ?? '', uuid)
  const recordUrl = registryUrl(url, 'businesses', 'businesses', 'business-registrar', recordId)
  const { data: record } = await registryGet(recordUrl)
  assert.equal(record.recordId, recordId)
  assert.equal(record.revisionId, '1')
  assert.deepEqual(record.domainData, { legalName: expectedName, registrationNumber, registeringOffice: 'central', status: 'registered' })
  const records = await matching()
  assert.equal(records.length, 1)
  assert.equal(records[0].recordId, recordId)
  return { matchingRecords: records.length, revision: Number(record.revisionId) }
}

async function exercise(browser, url, journey) {
  const page = await browser.newPage({ viewport: { width: 390, height: 900 } })
  page.setDefaultTimeout(8_000)
  const errors = []
  const requests = []
  page.on('pageerror', () => errors.push('uncaught page error'))
  page.on('request', request => {
    const path = new URL(request.url()).pathname
    if (path.startsWith('/registry/') || path.startsWith('/api/functions/')) requests.push(request)
  })
  try {
    const result = await journey(page, url)
    assert.deepEqual(errors, [])
    assert.ok(requests.some(request => new URL(request.url()).pathname.startsWith('/registry/')))
    assert.ok(requests.some(request => new URL(request.url()).pathname.startsWith('/api/functions/')))
    for (const request of requests) {
      const path = new URL(request.url()).pathname
      if (path.includes('/v1/actions/')) assert.ok(path.endsWith('/target-conditions'))
      const headers = await request.allHeaders()
      assert.equal(Boolean(headers.authorization), false, 'The browser sent an Authorization header.')
      assert.equal(headers['registry-client'], 'page')
    }
    return { ...result, browserBearer: false }
  } finally {
    await page.close()
  }
}

async function main() {
  const inputs = process.argv.slice(2)
  assert.ok(inputs.length === 3 && inputs.every(isAbsolute),
    'Usage: node test-service-previews.mjs /absolute/rstack /absolute/playwright/index.mjs /absolute/client.tgz')
  const [rstack, browserModule, clientTarball] = inputs
  const examples = process.env.RSTACK_PREVIEW_EXAMPLES_DIR ?? sourceExamples
  const roots = [process.env.RSTACK_PREVIEW_INSTALL_ROOT, process.env.RSTACK_PREVIEW_BIN_DIR]
  const managed = roots.some(value => value !== undefined)
  assert.ok(!managed || roots.every(value => value && isAbsolute(value)),
    'Set RSTACK_PREVIEW_INSTALL_ROOT and RSTACK_PREVIEW_BIN_DIR together to absolute paths.')
  assert.ok(isAbsolute(examples), 'RSTACK_PREVIEW_EXAMPLES_DIR must be absolute.')
  assert.ok(!managed || process.env.RSTACK_PREVIEW_EXAMPLES_DIR,
    'Managed candidate smoke requires RSTACK_PREVIEW_EXAMPLES_DIR with delivered locks.')
  const globalFlags = managed ? ['--install-root', roots[0], '--bin-dir', roots[1]] : []
  const archive = await previewClientArchive(clientTarball)
  assert.ok((await stat(clientTarball)).isFile(), 'Supply a matching @registrystack/client tarball.')
  const { chromium } = await import(pathToFileURL(browserModule).href)
  const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM })
  const scratch = await mkdtemp(join(tmpdir(), 'rstack-service-previews-'))
  let keepScratch = false
  const state = join(scratch, 'state')
  const env = { ...process.env, RSTACK_DEV_STATE_DIR: state }
  delete env.RSTACK_DEV_DATABASE_URL
  delete env.RSTACK_DEV_DATABASE_CA
  if (managed) {
    delete env.RSTACK_BREG_BIN
    delete env.RSTACK_BREGCTL_BIN
  }
  const devArgs = (...args) => [...globalFlags, 'dev', ...args, '--format', 'json']
  const dev = async (...args) => JSON.parse(await command(rstack, devArgs(...args), env))
  async function installProject(name, destination = name) {
    const project = join(scratch, destination)
    await cp(join(examples, name), project, { recursive: true,
      filter: file => file !== join(examples, name, 'node_modules') })
    await stagePreviewClient(project, archive, { pin: !process.env.RSTACK_PREVIEW_EXAMPLES_DIR })
    const before = await treeDigest(project)
    await command('npm', ['ci', '--prefix', project, '--ignore-scripts', '--no-audit', '--no-fund'])
    assert.equal(await treeDigest(project), before, 'npm ci modified the delivered example.')
    return project
  }
  async function runProject(project, functionName, journey, onReady) {
    const before = await treeDigest(project)
    // Keep recovery state if startup times out and the driver never sees a run ID.
    keepScratch = true
    const report = await dev('start', project, '--ttl', '5m')
    let url
    let privateOrigin
    let result
    try {
      await onReady?.()
      assert.equal(report.status, 'ready')
      assert.equal(report.database.mode, 'managed')
      const status = await dev('status', report.run_id)
      assert.equal(status.status, 'ready')
      url = loopback(report.preview ?? report.application)
      assert.equal(loopback(status.preview ?? status.application).href, url.href)
      const marker = join(dirname(report.logs), 'application-preview-function-origin')
      privateOrigin = await readPrivateOrigin(marker)
      assert.notEqual(privateOrigin.origin, url.origin)
      const anonymous = await fetch(new URL(`/functions/${functionName}`, privateOrigin), {
        method: 'POST',
        signal: AbortSignal.timeout(2_000),
        redirect: 'error',
      })
      assert.equal(anonymous.status, 401, 'The private function must require a caller.')
      await anonymous.body?.cancel()
      const wrongOrigin = await fetch(new URL(`/api/functions/${functionName}`, url), {
        method: 'POST',
        headers: { Origin: 'https://other.invalid', 'Registry-Client': 'page' },
        signal: AbortSignal.timeout(2_000),
        redirect: 'error',
      })
      assert.equal(wrongOrigin.status, 403, 'The preview gateway allowed a different browser origin.')
      await wrongOrigin.body?.cancel()
      result = await exercise(browser, url, journey)
    } finally {
      const stopped = await dev('stop', report.run_id, '--clean')
      assert.equal(stopped.cleaned, true)
      const volumes = await command('docker', ['volume', 'ls', '-q', '--filter', `name=${report.database.volume}`])
      assert.ok(!volumes.split('\n').includes(report.database.volume), 'The managed volume survived clean stop.')
      const containers = await command('docker', ['ps', '-aq', '--filter', `label=org.registrystack.rstack.dev-run=${report.run_id}`])
      assert.equal(containers.trim(), '', 'The managed PostgreSQL container survived clean stop.')
      keepScratch = false
    }
    for (const address of [url, privateOrigin]) {
      await assert.rejects(fetch(address, { signal: AbortSignal.timeout(2_000) }), { name: 'TypeError' })
    }
    assert.equal(await treeDigest(project), before, 'Preview modified the authored project.')
    return { result, volume: report.database.volume }
  }

  try {
    await mkdir(state, { mode: 0o700 })
    const medicalProject = await installProject('medical-renewal')
    const businessProject = await installProject('business-registration')
    const medical = await runProject(medicalProject, 'renew', renewal)
    const registered = await runProject(businessProject, 'register-business', business)
    assert.notEqual(medical.volume, registered.volume)

    const results = [
      { name: 'medical-renewal', ...medical.result, directAnonymousStatus: 401, wrongOriginStatus: 403 },
      { name: 'business-registration', ...registered.result, directAnonymousStatus: 401, wrongOriginStatus: 403 },
    ]

    if (!managed) {
      const entry = join(businessProject, 'functions', 'register-business', 'index.ts')
      const source = await readFile(entry, 'utf8')
      // Keep the normal function binding and use distinctive data to prove the edit was built.
      const edited = source.replace(
        "businesses.invoke('register-business', input,",
        "businesses.invoke('register-business', { ...input, legalName: 'Rebuilt Service Cooperative' },",
      )
      assert.notEqual(source, edited)
      await writeFile(entry, edited)
      const restoreNativeSource = await editAfterBuild(businessProject)
      const editedRun = await runProject(businessProject, 'register-business',
        (page, url) => business(page, url, 'Rebuilt Service Cooperative'), restoreNativeSource)
      results.push({ name: 'business-registration', rebuiltSource: true, capturedNativeSource: true,
        ...editedRun.result, directAnonymousStatus: 401, wrongOriginStatus: 403 })

      for (const phase of ['preview-build', 'post-breg', 'changed-native']) {
        const project = await installProject('business-registration', phase)
        const failureState = join(scratch, phase + '-state')
        await mkdir(failureState, { mode: 0o700 })
        const failureEnv = { ...env, RSTACK_DEV_STATE_DIR: failureState }
        keepScratch = true
        const probe = phase === 'changed-native' ? editBeforeCapture : failedStart
        results.push(await probe({
          project, state: failureState, env: failureEnv, afterBreg: phase === 'post-breg',
          start: [rstack, ...devArgs('start', project, '--ttl', '5m')],
          stop: run => command(rstack, devArgs('stop', run, '--clean'), failureEnv),
          docker: (...args) => command('docker', args, failureEnv),
        }))
        keepScratch = false
      }
    }
    console.log(JSON.stringify(results))
  } finally {
    try {
      await browser.close()
    } finally {
      if (keepScratch) console.error(`Preview recovery state was kept at ${scratch}.`)
      else await rm(scratch, { recursive: true, force: true })
    }
  }
}

main().catch(error => {
  console.error(error.message)
  process.exitCode = 1
})
