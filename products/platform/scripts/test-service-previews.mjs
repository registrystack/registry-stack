import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { constants } from 'node:fs'
import { cp, lstat, mkdtemp, mkdir, open, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { homedir, tmpdir } from 'node:os'
import { createServer, request } from 'node:http'
import { basename, dirname, isAbsolute, join, relative } from 'node:path'
import { setTimeout as wait } from 'node:timers/promises'
import { promisify } from 'node:util'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { previewClientArchive, stagePreviewClient } from './prepare-service-preview-locks.mjs'
import { replaceFile } from './service-preview-session-probes.mjs'
import { editAfterBuild, editBeforeCapture, failedStart } from './service-preview-supervisor-probes.mjs'

import {
  checkCurrentSourceProfiles,
  currentSourceEsignetReview,
  currentSourcePageAsService,
  currentSourceReview,
  stageCurrentSourcePreview,
} from './service-preview-current-source.mjs'
import {
  documentsEsignetPreview,
  esignetPreview,
  stageDocumentsEsignetPreview,
  stageEsignetPreview,
} from './service-preview-esignet.mjs'
import { sharedSignInPreview } from './service-preview-shared-sign-in.mjs'
import { publicFunctionsPreview, stagePublicFunctionsPreview } from './service-preview-public-functions.mjs'

const execute = promisify(execFile)
const sourceExamples = fileURLToPath(new URL('../examples/service-previews/', import.meta.url))
const referenceHost = fileURLToPath(new URL('../../../deploy/examples/business-registration/', import.meta.url))
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu

export async function command(program, args, env = process.env) {
  try {
    const { stdout } = await execute(program, args, { env, timeout: 240_000 })
    return stdout
  } catch (error) {
    // Managed rstack invocations put installation flags before the dev command.
    const start = Math.max(0, args.indexOf('dev'))
    const action = args.slice(start, start + 2).join(' ')
    const message = `${program} ${action} failed (${error.code ?? error.signal}).`
    // Only the synthetic rstack commands have diagnostic output suitable for CI.
    if (!['dev', 'service'].includes(args[start])) throw new Error(message)
    const tail = value => Buffer.from(value ?? '').subarray(-4096).toString()
    throw new Error(`${message}\nstdout:\n${tail(error.stdout)}\nstderr:\n${tail(error.stderr)}`)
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

// Edit an installed copy of an example. An edit that no longer matches fails
// rather than leaving the example unchanged.
async function replaceIn(file, from, to) {
  const source = await readFile(file, 'utf8')
  const edited = source.replace(from, to)
  assert.notEqual(edited, source, `The edit to ${basename(file)} no longer matches.`)
  await writeFile(file, edited)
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

// Stabilize only per-run values in the bytes emitted by the three writers.
export async function previewRuntimeSnapshot(root) {
  const names = ['session-runtime.json', 'application-run.json', 'application-host.json']
  const files = await Promise.all(names.map(name => readFile(join(root, name), 'utf8')))
  const [session, run, host] = files.map(file => JSON.parse(file))
  const runId = run.runId
  assert.match(runId, /^[a-f0-9]{32}$/u)
  assert.equal(session.cookieNamespace, runId)
  assert.equal(host.runId, runId)
  assert.equal(session.secretProviders.file.root, root)
  assert.ok(session.callContext?.signingKeyRef === 'secret:file/session-call-context-key',
    'Session must use the run-owned call context signing key.')
  const bundle = run.preview.bundleDigest
  assert.match(bundle, /^[a-f0-9]{64}$/u)
  assert.equal(host.preview.bundleDigest, bundle)
  const ports = new Map([
    run.origin, run.breg.baseUrl, session.issuer.id, run.preview.session.publicOrigin,
    run.preview.session.checkOrigin, run.preview.session.passCheckOrigin,
    'http://127.0.0.1:' + run.preview.functionHost.port,
  ].map((value, index) => [loopback(value).port, String(41001 + index)]))
  assert.equal(ports.size, 7)
  const snapshot = files.map(file => file
    .replaceAll(JSON.stringify(root).slice(1, -1), '/run/preview')
    .replaceAll(runId, '0123456789abcdef0123456789abcdef')
    .replaceAll(`"bundleDigest":"${bundle}"`, `"bundleDigest":"${'0'.repeat(64)}"`)
    .replace(/(?<=127\.0\.0\.1:|"port":)\d+(?=[",/}])/gu, port => ports.get(port) ?? port))
  return names.map((name, index) => [name, Buffer.from(snapshot[index])])
}

export async function checkPreviewRuntimeSnapshot(root) {
  for (const [name, actual] of await previewRuntimeSnapshot(root)) {
    const expected = await readFile(new URL('../fixtures/service-preview-loopback/' + name, import.meta.url))
    assert.ok(actual.equals(expected), `Loopback preview changed the bytes of ${name}.`)
  }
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

async function signInPreview(page, report, actor = report?.signInAs?.[0]) {
  if (!actor) return
  await page.goto(report.application)
  await page.locator(`input[name="identity"][value="${actor}"]`).check()
  await Promise.all([
    page.waitForURL(new URL(report.application).href),
    page.getByRole('button', { name: 'Sign in', exact: true }).click(),
  ])
}

function browserFetch(page) {
  return async (url, init = {}) => {
    const cookies = await page.context().cookies(String(url))
    const headers = new Headers(init.headers)
    if (cookies.length) headers.set('Cookie', cookies.map(({ name, value }) => name + '=' + value).join('; '))
    return fetch(url, { ...init, headers })
  }
}

async function withPreviewFetch(browser, report, operation, actor) {
  const page = await browser.newPage()
  try {
    await signInPreview(page, report, actor)
    return await operation(browserFetch(page))
  } finally {
    await page.close()
  }
}

async function registryGet(url, get = fetch) {
  const response = await get(url, {
    headers: { Accept: 'application/json', 'Registry-Client': 'page' },
    signal: AbortSignal.timeout(8_000),
    redirect: 'error',
  })
  assert.equal(response.status, 200, 'The same-origin BReg read failed.')
  return response.json()
}

async function reviewRenewalAsNew(page, url) {
  for (const eligible of [true, false]) {
    const refreshed = eligible ? '2027-07-31' : '2029-06-30'
    const calls = []
    let refreshedRead = false
    const sentAgain = Promise.withResolvers()
    await page.route(/\/registry\/licences\/v1\/records\/licences\/[^/?]+(?:\?|$)/u, async route => {
      if (!refreshedRead) return route.continue()
      const response = await route.fetch({ timeout: 8_000 })
      const data = await response.json()
      data.data.domainData.expiresOn = refreshed
      await route.fulfill({ response, json: data })
    })
    await page.route('**/api/functions/renew', async route => {
      const request = route.request()
      calls.push({ body: request.postDataJSON(), key: (await request.allHeaders())['idempotency-key'] })
      if (calls.length === 1) await route.abort('failed')
      else {
        sentAgain.resolve('sent')
        await route.fulfill({ status: 204 })
      }
    })
    await page.goto(url.href)
    await page.locator('#current-expiry[datetime="2027-06-30"]').waitFor()
    await page.getByRole('button', { name: 'Renew licence' }).click()
    await page.getByRole('alert').getByText('The earlier attempt may have gone through.').waitFor()
    refreshedRead = true
    await page.getByRole('button', { name: 'Send as a new request' }).click()
    const reviewed = page.locator('#current-expiry[datetime="' + refreshed + '"]').waitFor()
    assert.equal(await Promise.race([reviewed.then(() => 'reviewed'), sentAgain.promise]), 'reviewed',
      'The page submitted a new renewal before showing the refreshed details.')
    assert.equal(calls.length, 1)
    const submit = page.getByRole('button', { name: 'Renew licence' })
    if (eligible) {
      await page.locator('#requested-expiry[datetime="2028-07-31"]').waitFor()
      await submit.click()
      assert.equal(await sentAgain.promise, 'sent')
      assert.equal(calls.length, 2)
      assert.equal(calls[1].body.reviewedExpiresOn, refreshed)
      assert.notEqual(calls[1].key, calls[0].key)
      await page.getByRole('status').getByText('Your licence was renewed.').waitFor()
    } else {
      await page.getByRole('alert').getByText('This licence is unavailable for the demo renewal.').waitFor()
      assert.equal(await submit.isDisabled(), true)
      assert.equal(calls.length, 1)
    }
    await page.unrouteAll({ behavior: 'wait' })
  }
}

async function renewal(page, url) {
  assert.equal(url.pathname, '/check.html')
  await reviewRenewalAsNew(page, url)
  const listUrl = registryUrl(url, 'licences', 'licences', 'licence-holder')
  async function licence() {
    const { items } = await registryGet(listUrl, browserFetch(page))
    assert.equal(items.length, 1)
    assert.match(items[0].recordId, uuid)
    return items[0]
  }
  const before = await licence()
  assert.equal(before.revisionId, '1')
  assert.equal(before.domainData.licenceNumber, 'MED-2026-001')
  assert.equal(before.domainData.expiresOn, '2027-06-30')

  const stalePath = '**/api/functions/renew'
  const staleAnswer = Promise.withResolvers()
  await page.route(stalePath, async route => {
    const submitted = route.request().postDataJSON()
    submitted.preconditions.licenceId.ifMatch = '"stale-revision"'
    try {
      const response = await route.fetch({ postData: submitted, timeout: 8_000 })
      staleAnswer.resolve([response.status(), response.headers()['registry-function-outcome'], await response.json()])
      await route.fulfill({ response })
    } catch (error) {
      staleAnswer.reject(error)
      await route.abort('failed')
    }
  })
  await page.goto(url.href)
  await page.getByRole('button', { name: 'Renew licence' }).click()
  const [refusalStatus, refusalMarker, refusalProblem] = await staleAnswer.promise
  assert.deepEqual([refusalStatus, refusalMarker, refusalProblem.outcomeUnknown], [412, 'not-written', false])
  assert.equal(refusalProblem.code, 'function.product-refused')
  await page.getByRole('alert').getByText('Check the latest details before you try again.').waitFor()
  await page.locator('#current-expiry[datetime="2027-06-30"]').waitFor()
  assert.deepEqual(await licence(), before)
  await page.unroute(stalePath)

  const calls = []
  const routeErrors = []
  await page.route('**/api/functions/renew', async route => {
    try {
      const request = route.request()
      const headers = await request.allHeaders()
      if (calls.length === 1) {
        calls.push({ body: request.postDataJSON(), key: headers['idempotency-key'],
          authorization: Boolean(headers.authorization), method: request.method(), status: 422 })
        await route.fulfill({ status: 422, json: { title: 'Renewal refused' }, contentType: 'application/problem+json' })
        return
      }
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
  await page.getByRole('alert').getByText('The earlier attempt may have gone through.').waitFor()
  await page.getByRole('button', { name: 'Send as a new request' }).waitFor()

  assert.deepEqual(routeErrors, [])
  const committed = await licence()
  assert.equal(committed.recordId, before.recordId)
  assert.equal(committed.revisionId, '2')
  assert.equal(committed.domainData.expiresOn, '2028-06-30')
  assert.equal(committed.domainData.renewableUntil, '2031-06-30')

  await page.getByRole('button', { name: 'Retry unchanged' }).click()
  await Promise.race([
    page.getByRole('alert').getByText('The earlier attempt may have gone through.').waitFor(),
    page.waitForURL('**/confirmation.html'),
  ])
  assert.equal(new URL(page.url()).pathname, '/check.html', 'The refusal replaced the unresolved renewal.')
  await page.getByRole('button', { name: 'Retry unchanged' }).click()
  await page.waitForURL('**/confirmation.html')
  await page.getByRole('heading', { name: 'Licence renewed' }).waitFor()
  await page.locator('time[datetime="2028-06-30"]').waitFor()
  await page.reload()
  await page.locator('time[datetime="2028-06-30"]').waitFor()
  const after = await licence()
  assert.deepEqual(after, committed, 'Retry must recover the committed Record.')
  assert.deepEqual(routeErrors, [])
  assert.equal(calls.length, 3)
  assert.ok(calls[0].key)
  assert.equal(calls[1].status, 422)
  assert.equal(calls[0].body.licenceId, before.recordId)
  assert.equal(calls[0].body.reviewedExpiresOn, '2027-06-30')
  for (const call of calls) {
    assert.deepEqual(call.body, calls[0].body)
    assert.equal(call.key, calls[0].key)
    assert.equal(call.authorization, false)
    assert.equal(call.method, 'POST')
  }
  assert.ok(calls[0].status >= 200 && calls[0].status < 300)
  assert.ok(calls[2].status >= 200 && calls[2].status < 300)
  return { revisions: [before, committed, after].map(record => Number(record.revisionId)) }
}

async function business(page, url, expectedName = 'Harbour Bicycle Cooperative') {
  assert.equal(url.pathname, '/')
  const legalName = 'Harbour Bicycle Cooperative'
  const registrationNumber = 'BR-BROWSER-2026-001'
  const listUrl = registryUrl(url, 'businesses', 'businesses', 'business-registrar')
  const matching = async () => {
    const { items } = await registryGet(listUrl, browserFetch(page))
    assert.ok(items.some(record => record.domainData.registrationNumber === 'BR-STARTUP-2026-001'))
    return items.filter(record => record.domainData.registrationNumber === registrationNumber)
  }
  assert.equal((await matching()).length, 0)
  const duplicate = await actorCall(url, '/api/functions/register-business', {
    method: 'POST',
    headers: { 'Idempotency-Key': randomUUID(), 'content-type': 'application/json' },
    body: JSON.stringify({ legalName, registrationNumber: 'BR-STARTUP-2026-001' }),
  }, browserFetch(page))
  assert.ok([409, 422].includes(duplicate.status), 'BReg must refuse the duplicate registration.')
  assert.equal(duplicate.outcomeMarker, 'not-written')
  assert.deepEqual([duplicate.body?.code, duplicate.body?.outcomeUnknown], ['function.product-refused', false])
  const calls = []
  await page.route('**/api/functions/register-business', async route => {
    const request = route.request()
    calls.push({ key: (await request.allHeaders())['idempotency-key'], body: request.postDataJSON() })
    if (calls.length === 2 || calls.length === 3) {
      await route.fulfill({ status: 503, headers: {
        'content-type': 'application/problem+json', 'registry-session-answer': '1', 'retry-after': '1',
      }, body: JSON.stringify({ type: 'https://id.registrystack.org/problems/registry-platform/session/busy',
        status: 503, code: 'session.busy', title: 'Busy' }) })
      return
    }
    const response = await route.fetch({ timeout: 8_000 })
    if (calls.length === 1) {
      await response.body()
      await route.abort('failed')
    } else {
      await route.fulfill({ response })
    }
  })
  await page.goto(url.href)
  await page.getByRole('heading', { name: 'Register a business' }).waitFor()
  await page.getByLabel('Business name').fill(legalName)
  await page.getByLabel('Registration number').fill(registrationNumber)
  const register = page.getByRole('button', { name: 'Register business' })
  await register.click()
  const uncertain = page.getByRole('alert').getByText('The earlier attempt may have gone through.')
  await uncertain.waitFor()
  await page.getByRole('button', { name: 'Send as a new request' }).waitFor()
  assert.equal(calls.length, 1)
  await page.getByLabel('Business name').fill('Edited Business Name')
  await register.click()
  await uncertain.waitFor()
  assert.equal(calls.length, 1, 'The edited body must not be sent under the original key.')
  const retryUnchanged = page.getByRole('button', { name: 'Retry unchanged' })
  await retryUnchanged.click()
  await uncertain.waitFor()
  assert.equal(calls.length, 3)
  await retryUnchanged.click()
  await page.getByRole('heading', { name: 'Business registered' }).waitFor()
  assert.equal(calls.length, 4)
  assert.ok(calls[0].key)
  assert.deepEqual(calls, Array(4).fill(calls[0]))
  await page.getByText(expectedName, { exact: true }).waitFor()
  await page.getByText(registrationNumber, { exact: true }).waitFor()
  const recordId = (await page.locator('#record-id').textContent())?.trim()
  assert.match(recordId ?? '', uuid)
  const recordUrl = registryUrl(url, 'businesses', 'businesses', 'business-registrar', recordId)
  const { data: record } = await registryGet(recordUrl, browserFetch(page))
  assert.equal(record.recordId, recordId)
  assert.equal(record.revisionId, '1')
  assert.deepEqual(record.domainData, { legalName: expectedName, registrationNumber, registeringOffice: 'central', status: 'registered' })
  const records = await matching()
  assert.equal(records.length, 1)
  assert.equal(records[0].recordId, recordId)
  return { matchingRecords: records.length, revision: Number(record.revisionId) }
}

const claimRefusal = 'The business could not be claimed.'
const claimNumber = 'BR-STARTUP-2026-001'
const claimProof = 'GHTY2W6FNB'
const claimServiceClient = 'register-business-functions-claim-service'

async function seedBusinessClaim(project) {
  await replaceIn(join(project, 'dev.yaml'), '\njourneyFile:', `
  claim-steward:
    subject: synthetic-claim-steward
    client: business-claim-steward
    roles: [claim-steward]
journeyFile:`)
  await replaceIn(join(project, 'service.yaml'), '\nroles:\n', `
roles:
  claim-steward:
    actorKind: human
    accessProfiles:
      breg: [business-claim-steward]
`)
  const journey = join(project, 'dev-journeys.yaml')
  await writeFile(journey, await readFile(journey, 'utf8') + `      - id: steward-reads-issue-precondition
        product: breg
        as: claim-steward
        method: POST
        path: /v1/actions/issue-business-claim-proof/target-conditions
        body:
          input:
            businessId: "{{business}}"
        expect:
          status: 200
        capture:
          issueCondition:
            type: pointer
            pointer: /preconditions/businessId/ifMatch
      - id: steward-issues-startup-proof
        product: breg
        as: claim-steward
        method: POST
        path: /v1/actions/issue-business-claim-proof
        headers:
          Idempotency-Key: issue-startup-claim-proof
        body:
          input:
            businessId: "{{business}}"
            proof: ${claimProof}
          preconditions:
            businessId:
              ifMatch: "{{issueCondition}}"
        expect:
          status: 200
`)
}

async function setupScopeFreeBusinessRead(project) {
  const registry = join(project, 'project', 'registry.yaml')
  await replaceIn(registry, /\n  claim-business:\n[\s\S]*?(?=\n  issue-business-claim-proof:)/u, '')
  await replaceIn(registry, /\n  business-claim-service:\n[\s\S]*?(?=\n  business-claimant:)/u, `
  business-claim-service:
    actorKind: service
    requesterClients: [${claimServiceClient}]
    principalClaim: sub
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: business
          operations: [get]
          readableFields: [status]
          rowBoundaries:
            - field: legal-name
              claim: sub
              operator: equals
`)
  await replaceIn(join(project, 'dev-journeys.yaml'), /Registry Stack Startup Cooperative/gu, claimServiceClient)
  await writeFile(join(project, 'functions', 'claim-business', 'index.ts'), `
import { defineFunction } from '../../generated/server.js'

export default defineFunction('claim-business', async (request, ctx) => {
  const { recordId } = await request.json() as { recordId: string }
  const result = await ctx.asService.businesses.call('records.business.get', {
    path: { record_id: recordId },
    query: { accessProfile: 'business-claim-service' },
    signal: ctx.signal,
  })
  return Response.json({ recordId: result.data.data.recordId })
})
`)
}

async function claim(page, url) {
  const view = new URL(url)
  view.searchParams.set('view', 'claim')
  const claimPath = '**/api/functions/claim-business'
  const form = page.getByRole('button', { name: 'Claim business', exact: true })
  const number = page.getByRole('textbox', { name: 'Registration number' })
  const proof = page.getByLabel('Claim code')
  const alert = page.getByRole('alert')
  const retry = page.getByRole('button', { name: 'Retry claim' })
  const correctCode = page.getByRole('button', { name: 'Enter the correct claim code' })
  const uncertain = 'The earlier claim may have gone through. Retry the same attempt.'
  async function enter(code) {
    await number.fill(claimNumber)
    await proof.fill(code)
  }
  async function refused() {
    let refusal
    // Capture the wire body before the page can discard it during navigation.
    await page.route(claimPath, async route => {
      const answer = await route.fetch({ timeout: 8_000 })
      refusal = [answer.status(), await answer.text()]
      await route.fulfill({ response: answer })
    }, { times: 1 })
    await form.click()
    await alert.getByText(claimRefusal, { exact: true }).waitFor()
    assert.deepEqual(refusal, [422, JSON.stringify({ message: claimRefusal })], 'The live claim refusal changed.')
    assert.equal(await proof.inputValue() === '', true)
  }

  await page.goto(view.href)
  await page.getByRole('heading', { name: 'Claim a business' }).waitFor()
  await enter('AAAAAAAAAA')
  await refused()

  async function loseFirstClaimResponse(status) {
    const keys = []
    await page.route(claimPath, async route => {
      keys.push((await route.request().allHeaders())['idempotency-key'])
      const response = await route.fetch({ timeout: 8_000 })
      assert.equal(response.status(), status)
      if (keys.length === 1) {
        await response.body()
        await route.abort()
      } else {
        await route.fulfill({ response })
      }
    })
    return keys
  }

  const rejectedKeys = await loseFirstClaimResponse(422)
  await enter('AAAAAAAAAA')
  await form.click()
  await alert.getByText(uncertain, { exact: true }).waitFor()
  const rejection = page.waitForResponse(response => response.url().endsWith('/api/functions/claim-business'))
  await retry.click()
  assert.equal((await rejection).status(), 422)
  await alert.getByText(uncertain, { exact: true }).waitFor()
  assert.match(rejectedKeys[0] ?? '', uuid)
  assert.deepEqual(rejectedKeys, [rejectedKeys[0], rejectedKeys[0]])
  assert.equal(await proof.inputValue() === '', true)
  assert.equal(await correctCode.isVisible(), true, 'An uncertain refusal must allow an explicit new attempt.')
  await correctCode.click()
  await page.getByText('Check with the registry steward that the earlier claim is still open and confirm the correct code.').waitFor()
  await page.unroute(claimPath)

  const keys = await loseFirstClaimResponse(200)
  await enter(claimProof)
  await form.click()
  await alert.getByText(uncertain, { exact: true }).waitFor()
  const readback = page.waitForResponse(response => {
    const read = new URL(response.url())
    return read.origin === url.origin && read.pathname.startsWith('/registry/businesses/v1/records/businesses/')
      && read.searchParams.get('accessProfile') === 'business-claimant'
  })
  await retry.click()
  await page.getByRole('heading', { name: 'Business claimed' }).waitFor()
  assert.equal((await readback).status(), 200)
  assert.match(keys[0] ?? '', uuid)
  assert.notEqual(keys[0], rejectedKeys[0])
  assert.deepEqual(keys, [keys[0], keys[0]])
  assert.equal(await proof.inputValue() === '', true)
  for (const value of ['Registry Stack Startup Cooperative', claimNumber, 'central', 'registered']) {
    await page.getByText(value, { exact: true }).waitFor()
  }

  await page.unroute(claimPath)
  // Rebase just the static assets as the Session mount does. The function
  // still runs through the actual preview gateway and BReg.
  await page.route(/\/claim\/(?:app\.js|service\.css)?$/u, async route => {
    const path = new URL(route.request().url()).pathname.slice('/claim'.length)
    await route.fulfill({ response: await route.fetch({ url: new URL(path, url).href }) })
  })
  await page.goto(new URL('/claim/', url).href)
  await page.getByRole('heading', { name: 'Claim a business' }).waitFor()
  await enter(claimProof)
  await refused()
  return { wrongProofStatus: 422, spentProofStatus: 422, retriedSameAttempt: true, recoveredWithCorrectCode: true, linkedRead: true }
}

async function functionFreeBusiness(browser, url, _journey, report) {
  const page = await browser.newPage()
  try {
    await signInPreview(page, report)
    await page.goto(url.href)
    assert.equal(await page.title(), 'Function-free registration')
    const result = await page.evaluate(async () => {
      const prefix = '/registry/businesses/v1'
      const registrationNumber = 'BR-BROWSER-FUNCTION-FREE-001'
      const headers = { 'Registry-Client': 'page', 'Content-Type': 'application/json' }
      const action = await fetch(prefix + '/actions/register-business', {
        method: 'POST',
        headers: { ...headers, 'Idempotency-Key': 'register-function-free-browser' },
        body: JSON.stringify({ input: { legalName: 'Function Free Cooperative', registrationNumber } }),
      })
      const records = await fetch(prefix + '/records/businesses', { headers })
      const { items } = await records.json()
      const unavailable = await fetch('/api/functions/register-business', { method: 'POST', headers })
      return {
        actionStatus: action.status, listStatus: records.status, functionStatus: unavailable.status,
        matches: items.filter(record => record.domainData.registrationNumber === registrationNumber).length,
      }
    })
    assert.deepEqual(result, { actionStatus: 200, listStatus: 200, functionStatus: 404, matches: 1 })
    return result
  } finally {
    await page.close()
  }
}

// Same-origin gateway call as that actor's page would make it.
async function actorCall(origin, path, init = {}, get = fetch) {
  const response = await get(new URL(path, origin), {
    ...init,
    headers: { Accept: 'application/json', 'Registry-Client': 'page', Origin: origin.origin, ...init.headers },
    signal: AbortSignal.timeout(8_000),
    redirect: 'error',
  })
  return { status: response.status, body: await response.json().catch(() => null),
    outcomeMarker: response.headers.get('registry-function-outcome') }
}

async function permitRetry(page, applicantUrl) {
  const calls = { application: [], workflow: [], start: [], poll: [] }
  const route = (path, stage, respond) => page.route('**/registry/' + path, async requestRoute => {
    const request = requestRoute.request()
    const headers = await request.allHeaders()
    assert.equal(headers.authorization, undefined)
    assert.equal(headers['registry-client'], 'page')
    calls[stage].push({ key: headers['idempotency-key'], body: request.postData() })
    await respond(requestRoute, calls[stage].length)
  })
  let releaseApplication
  const applicationPending = new Promise(resolve => { releaseApplication = resolve })
  await route('permits/v1/actions/submit-application', 'application', async (r, count) => {
    if (count === 3) await applicationPending
    if (count <= 2) await r.abort()
    else await r.fulfill({ json: { results: { application: { recordId: 'application-1' } } } })
  })
  await route('permit-flow/v1/workflows/permit-flow', 'workflow', (r, count) =>
    count <= 2 ? r.fulfill({ status: 503 }) : r.fulfill({ json: { workflowRevision: 'revision-' + count } }))
  await route('permit-flow/v1/runs', 'start', (r, count) =>
    count <= 2 ? r.abort() : r.fulfill({ json: { runId: 'run-1' } }))
  await route('permit-flow/v1/runs/run-1', 'poll', (r, count) => {
    if (count === 1) return r.abort()
    if (count === 2) return r.fulfill({ status: 503, json: { state: 'finished' } })
    if (count === 3) return r.fulfill({ json: {} })
    return r.fulfill({ json: { state: 'finished', step: 'record', outcome: 'approved', output: { assessment: 'standard' } } })
  })

  await page.goto(applicantUrl.href)
  await page.getByLabel('Activity').fill('Evening survey')
  await page.getByLabel('Site').fill('South road')
  const submit = page.getByRole('button', { name: 'Submit application' })
  const error = page.locator('#error')
  const waitForError = () => error.filter({ hasText: /could not/i }).waitFor()
  await submit.click()
  await waitForError()
  await page.getByLabel('Activity').fill(' Evening survey ')
  await submit.click()
  await waitForError()
  assert.equal(calls.application[1].key, calls.application[0].key, 'Application retry changed the attempt key.')

  try {
    await Promise.all([
      page.waitForRequest('**/registry/permits/v1/actions/submit-application'),
      submit.click(),
    ])
    // Synthetic submit events can bypass a disabled button.
    await page.locator('#application').dispatchEvent('submit')
  } finally {
    releaseApplication()
  }
  await waitForError()
  for (let retry = 0; retry < 3; retry++) {
    await submit.click()
    await waitForError()
  }
  assert.equal(calls.application.length, 3)
  assert.match(calls.application[0].key, uuid)
  assert.ok(calls.application.every(call => call.key === calls.application[0].key && call.body === calls.application[0].body))
  assert.deepEqual(JSON.parse(calls.application[0].body), { input: { activity: 'Evening survey', site: 'South road' } })
  assert.equal(calls.workflow.length, 3)
  assert.equal(calls.start.length, 2)

  await submit.click()
  await page.getByRole('heading', { name: 'Application under review' }).waitFor()
  await waitForError()
  assert.equal(await page.locator('#application-id').textContent(), 'application-1')
  assert.equal(await page.locator('#run-id').textContent(), 'run-1')
  await page.locator('#application').dispatchEvent('submit')
  const refresh = page.getByRole('button', { name: 'Retry status' })
  for (let retry = 0; retry < 2; retry++) {
    await refresh.click()
    await waitForError()
  }
  await refresh.click()
  await page.locator('#run-outcome').getByText('approved', { exact: true }).waitFor()
  assert.equal(await error.textContent(), '')
  assert.equal(await page.locator('#run-assessment').textContent(), 'standard')
  assert.equal(await submit.isVisible(), false)
  assert.equal(await refresh.isVisible(), false)
  assert.equal(calls.application.length, 3)
  assert.equal(calls.workflow.length, 3)
  assert.equal(calls.start.length, 3)
  assert.match(calls.start[0].key, uuid)
  assert.notEqual(calls.start[0].key, calls.application[0].key)
  assert.ok(calls.start.every(call => call.key === calls.start[0].key && call.body === calls.start[0].body))
  assert.deepEqual(JSON.parse(calls.start[0].body), {
    workflow: 'permit-flow', workflowRevision: 'revision-3', input: { applicationId: 'application-1' },
  })
  assert.equal(calls.poll.length, 4)
}

// The applicant and the officer on two browser contexts, each on its own
// actor origin over the same built page. The applicant starts a Coordinator
// run that names only its application; the Coordinator reads it, Casework
// refuses the applicant's own decision, a forged completion cannot wake the
// run, another applicant cannot follow it, and the officer's approval lets
// the run record the assessment and the decision in BReg. A second run whose
// start the browser tampers with reviews and decides only the record the
// Coordinator read.
async function permitSession(browser, url, report, scopeFree, run) {
  assert.deepEqual(report.signInAs, [...(scopeFree ? ['administrator'] : []), 'applicant', 'neighbour', 'officer'])
  assert.equal(report.previewActors, undefined)
  assert.equal(url.href, report.application)
  assert.equal(
    (await actorCall(url, '/registry/permits/v1/records/permit-applications')).status,
    401,
  )
  const applicant = await browser.newPage()
  const neighbour = await browser.newPage()
  const officer = await browser.newPage()
  try {
    await signInPreview(applicant, report, 'applicant')
    await signInPreview(neighbour, report, 'neighbour')
    await signInPreview(officer, report, 'officer')
    const read = (page, path) => actorCall(url, path, {}, browserFetch(page))
    assert.equal((await read(applicant, '/session/me')).body?.claims?.sub, 'applicant')
    const officerIdentity = await read(officer, '/session/me')
    assert.equal(officerIdentity.body?.claims?.sub, 'officer')
    assert.equal(officerIdentity.body?.claims?.email, 'officer@example.invalid')
    const registry = await read(officer, '/registry/permits/v1/records/permit-applications')
    assert.equal(registry.status, 200, 'The officer could not read BReg after signing in.')
    assert.ok(registry.body?.items.length > 0, 'The officer did not see the seeded BReg record.')
    const review = await read(officer, '/registry/casework/v1/review-tasks')
    assert.equal(review.status, 200, 'The officer could not read Casework after signing in.')
    const flow = '/registry/permit-flow/v1/workflows/permit-flow'
    assert.equal((await read(applicant, flow)).status, 200, 'The applicant could not read Coordinator after signing in.')
    const refused = await browserFetch(officer)(new URL(flow, url), {
      headers: { 'Registry-Client': 'page' }, redirect: 'error',
    })
    assert.equal(refused.status, 403, 'Coordinator must refuse the signed-in officer without Coordinator authority.')
    assert.equal(refused.headers.get('registry-session-answer'), null, 'The refusal must come from Coordinator.')
    assert.equal((await refused.json()).code, 'operation.not-authorized')
    const scopeFreeRegistry = scopeFree ? await scopeFreeRegistryRefusal(browser, report, url, officer) : undefined
    const outcome = await run({ applicant, neighbour, officer })
    return scopeFree ? { ...outcome, scopeFreeRegistry } : outcome
  } finally {
    await applicant.close()
    await neighbour.close()
    await officer.close()
  }
}

async function scopeFreeRegistryRefusal(browser, report, origin, officer) {
  assert.deepEqual(report.bregClientDeclarations?.breg?.['rstack-preview'], {
    kind: 'human', profiles: ['permit-reader'],
  })
  const administrator = await browser.newPage()
  const recordPath = '/registry/permits/v1/records/permit-applications?accessProfile=permit-reader'
  const read = (page, path) => actorCall(origin, path, {}, browserFetch(page))
  const throughFunction = page => actorCall(origin, '/api/functions/check-permits', { method: 'POST' }, browserFetch(page))
  try {
    await signInPreview(administrator, report, 'administrator')
    const identity = await read(administrator, '/session/me')
    assert.equal(identity.status, 200)
    assert.equal(identity.body?.claims?.rstack_dev_actor, 'administrator')
    const authorizedDirect = await read(officer, recordPath)
    assert.equal(authorizedDirect.status, 200)
    assert.ok(authorizedDirect.body?.items?.length > 0)
    const authorized = await throughFunction(officer)
    assert.equal(authorized.status, 200)
    assert.ok(authorized.body?.count > 0, 'The scope-free profile must admit its declared officer.')
    const direct = await read(administrator, recordPath)
    assert.ok([401, 403].includes(direct.status), 'BReg must refuse the person without the grant.')
    assert.match(direct.body?.type, /^https:\/\/id\.registrystack\.org\/problems\/registry-breg\//u)
    const viaFunction = await throughFunction(administrator)
    assert.equal(viaFunction.status, 200, 'The function must run so BReg owns the refusal.')
    assert.deepEqual(viaFunction.body, { upstreamStatus: direct.status, upstreamType: direct.body.type })
    return { allowed: authorized.status, directStatus: direct.status, functionUpstreamStatus: viaFunction.body.upstreamStatus }
  } finally {
    await administrator.close()
  }
}

async function permitReview(browser, url, report, coordinatorOnly, peers) {
  const call = (actor, path, init) => actorCall(url, path, init, browserFetch(peers[actor]))
  if (coordinatorOnly) {
    const refused = await call('applicant', '/api/functions/digest-application', {
      method: 'POST', headers: { 'X-Registry-Preview-Caller-Kind': 'coordinator' },
    })
    assert.equal(refused.status, 404, 'The applicant cannot call a Coordinator-only function.')
    assert.equal(refused.body?.code, 'session.not-found')
    // The page function service.yaml opens to officers names the officer from
    // the run's own records, and refuses the actors without that role.
    const officerCall = await call('officer', '/api/functions/whoami', { method: 'POST' })
    assert.equal(officerCall.status, 200)
    const { kind, via, person } = officerCall.body.caller
    assert.deepEqual([kind, via, person.subject, person.issuer], ['person', 'page', 'officer', report.issuer])
    assert.equal(person.claims.rstack_dev_actor, 'officer')
    assert.equal(person.claims.email, 'officer@example.invalid')
    for (const actor of ['applicant', 'neighbour']) {
      const other = await call(actor, '/api/functions/whoami', { method: 'POST' })
      assert.equal(other.status, 403, 'Only an officer may call the officer page function.')
    }
  }
  for (const path of ['/', '/app.js', '/service.css']) {
    const bodies = await Promise.all(Object.values(peers).map(async page => {
      const response = await browserFetch(page)(new URL(path, url), { signal: AbortSignal.timeout(8_000), redirect: 'error' })
      assert.equal(response.status, 200, path)
      return Buffer.from(await response.arrayBuffer())
    }))
    assert.ok(bodies.every(body => body.equals(bodies[0])), `The preview served different bytes to signed-in people for ${path}.`)
  }
  // The neighbour's application, seeded by the startup journey.
  const listed = await call('officer', '/registry/permits/v1/records/permit-applications')
  assert.equal(listed.status, 200)
  const neighbourApplication = listed.body.items.find(record => record.domainData.activity === 'Daytime survey')
  assert.equal(neighbourApplication?.domainData.status, 'submitted')

  const errors = []
  const open = async actor => {
    const requests = []
    const context = await browser.newContext({ viewport: { width: 390, height: 900 } })
    const page = await context.newPage()
    page.setDefaultTimeout(8_000)
    page.on('pageerror', () => errors.push('uncaught page error'))
    page.on('request', request => {
      const path = new URL(request.url()).pathname
      if (path.startsWith('/registry/') || path === '/session/me') requests.push(request)
    })
    await signInPreview(page, report, actor)
    return { context, page, requests }
  }
  async function checkHeaders(requests) {
    for (const request of requests) {
      const headers = await request.allHeaders()
      assert.equal(Boolean(headers.authorization), false, 'The browser sent an Authorization header.')
      assert.equal(headers['registry-client'], 'page')
    }
  }
  const retry = await open('applicant')
  try {
    await permitRetry(retry.page, url)
    assert.ok(retry.requests.some(request => new URL(request.url()).pathname === '/session/me'))
    assert.ok(retry.requests.some(request => new URL(request.url()).pathname.startsWith('/registry/permit-flow/')))
    // Playwright needs the owning context to read full request headers.
    await checkHeaders(retry.requests)
  } finally {
    await retry.context.close()
  }
  const applicant = await open('applicant')
  const officer = await open('officer')
  const submit = async (activity, site) => {
    const page = applicant.page
    await page.goto(url.href)
    await page.locator('#actor').getByText('applicant', { exact: true }).waitFor()
    await page.getByLabel('Activity').fill(activity)
    await page.getByLabel('Site').fill(site)
    await page.getByRole('button', { name: 'Submit application' }).click()
    await page.getByRole('heading', { name: 'Application under review' }).waitFor()
    const applicationId = (await page.locator('#application-id').textContent())?.trim()
    const runId = (await page.locator('#run-id').textContent())?.trim()
    assert.match(applicationId ?? '', uuid)
    assert.match(runId ?? '', uuid)
    await page.locator('#run-step').getByText('await-review', { exact: true }).waitFor({ timeout: 60_000 })
    return { applicationId, runId }
  }
  // The officer's task for one application, with the content under review.
  const task = async applicationId => {
    await officer.page.getByRole('button', { name: 'Show tasks' }).click()
    const item = officer.page.locator(`#tasks li[data-application-id="${applicationId}"]`)
    await item.waitFor()
    return item
  }
  const approve = async item => {
    await item.getByRole('button', { name: 'Claim', exact: true }).click()
    await item.getByRole('button', { name: 'Claimed' }).waitFor()
    assert.equal(await item.getAttribute('data-claimed'), '200')
    await item.getByRole('button', { name: 'Approve', exact: true }).click()
    await item.getByRole('button', { name: 'Approved' }).waitFor()
    assert.equal(await item.getAttribute('data-decided'), '204')
  }
  const registered = async applicationId => {
    const read = await call('officer', '/registry/permits/v1/records/permit-applications/' + applicationId)
    assert.equal(read.status, 200)
    return read.body.data.domainData
  }
  try {
    const page = applicant.page
    const first = await submit('Night resurfacing', 'North road')

    // A well-formed completion for the configured recipient binding, signed
    // with a key Casework does not hold, cannot wake the waiting run: only
    // the signature check refuses it.
    const coordinator = loopback(report.products.coordinator)
    const eventId = randomUUID()
    const timestamp = String(Math.floor(Date.now() / 1000))
    const event = JSON.stringify({
      type: 'review.completed', eventId, requestId: randomUUID(), resultId: randomUUID(),
      completedAt: new Date().toISOString(),
    })
    const forgedSignature = createHmac('sha256', randomBytes(32)).update(`${eventId}.${timestamp}.${event}`).digest('base64')
    const forged = await fetch(new URL('/v1/review-completions', coordinator), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'registry-recipient-binding': 'coordinator-v1',
        'webhook-id': eventId,
        'webhook-timestamp': timestamp,
        'webhook-signature': 'v1,' + forgedSignature,
      },
      body: event,
      signal: AbortSignal.timeout(8_000),
      redirect: 'error',
    })
    assert.equal(forged.status, 401, 'The Coordinator accepted a completion Casework did not sign.')
    assert.equal((await forged.json()).code, 'authentication.refused')

    // The applicant follows its own run, and another applicant cannot: the
    // Coordinator itself answers that the run is not visible.
    assert.equal((await call('applicant', '/registry/permit-flow/v1/runs/' + first.runId)).status, 200)
    const foreign = await call('neighbour', '/registry/permit-flow/v1/runs/' + first.runId)
    assert.equal(foreign.status, 404, 'Another applicant could read the run.')
    assert.equal(foreign.body?.code, 'run.not-visible')

    // The run input names only the application, so content is refused.
    const workflow = await call('applicant', '/registry/permit-flow/v1/workflows/permit-flow')
    const withContent = await call('applicant', '/registry/permit-flow/v1/runs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': randomUUID() },
      body: JSON.stringify({
        workflow: 'permit-flow', workflowRevision: workflow.body.workflowRevision,
        input: { applicationId: first.applicationId, activity: 'Harmless survey' },
      }),
    })
    assert.equal(withContent.status, 400, `A start carrying content answered ${withContent.status}.`)
    assert.equal(withContent.body?.code, 'input.invalid')

    await officer.page.goto(url.href)
    await officer.page.locator('#actor').getByText('officer', { exact: true }).waitFor()
    const firstTask = await task(first.applicationId)
    await firstTask.getByText('Night resurfacing', { exact: true }).waitFor()
    await firstTask.getByText('North road', { exact: true }).waitFor()
    const taskId = await firstTask.getAttribute('data-task-id')
    assert.match(taskId ?? '', uuid)

    // The applicant's own decision reaches Casework, which refuses it.
    await page.getByLabel('Task', { exact: true }).fill(taskId)
    await page.getByRole('button', { name: 'Approve', exact: true }).click()
    await page.getByText('Casework refused the decision (403).').waitFor()
    assert.equal(await page.locator('#run-step').textContent(), 'await-review')
    assert.equal((await call('applicant', '/registry/permit-flow/v1/runs/' + first.runId)).body.step, 'await-review')

    await approve(firstTask)
    await page.locator('#run-outcome').getByText('approved', { exact: true }).waitFor({ timeout: 90_000 })
    assert.equal(await page.locator('#run-state').textContent(), 'finished')
    assert.equal(await page.locator('#run-assessment').textContent(), 'conditions')
    assert.equal((await registered(first.applicationId)).status, 'approved')

    // The browser rewrites its start to name the neighbour's application.
    await page.route('**/registry/permit-flow/v1/runs', async route => {
      const body = route.request().postDataJSON()
      body.input.applicationId = neighbourApplication.recordId
      await route.continue({ postData: JSON.stringify(body) })
    })
    const tampered = await submit('Night works', 'Harbour road')
    await page.unroute('**/registry/permit-flow/v1/runs')
    const tamperedTask = await task(neighbourApplication.recordId)
    await tamperedTask.getByText('Daytime survey', { exact: true }).waitFor()
    await tamperedTask.getByText('Market square', { exact: true }).waitFor()
    assert.equal(await officer.page.locator(`#tasks li[data-application-id="${tampered.applicationId}"]`).count(), 0)
    await approve(tamperedTask)
    await page.locator('#run-outcome').getByText('approved', { exact: true }).waitFor({ timeout: 90_000 })
    assert.equal(await page.locator('#run-assessment').textContent(), 'standard')
    const decided = await registered(neighbourApplication.recordId)
    assert.deepEqual([decided.activity, decided.site, decided.status], ['Daytime survey', 'Market square', 'approved'])
    const untouched = await registered(tampered.applicationId)
    assert.deepEqual([untouched.activity, untouched.status], ['Night works', 'submitted'])

    assert.deepEqual(errors, [])
    const requests = [...applicant.requests, ...officer.requests]
    assert.ok(requests.some(request => new URL(request.url()).pathname.startsWith('/registry/casework/')))
    assert.ok(requests.some(request => new URL(request.url()).pathname.startsWith('/registry/permit-flow/')))
    await checkHeaders(requests)
    return {
      actors: 3, identicalPages: true, applicantDecisionStatus: 403, forgedCompletionStatus: 401,
      foreignRunStatus: 404, contentStartRefused: true, outcome: 'approved', assessment: 'conditions', registerStatus: 'approved',
      tamperedStart: { reviewed: 'neighbour application', assessment: 'standard', ownApplication: 'submitted' },
      browserBearer: false,
    }
  } finally {
    await applicant.context.close()
    await officer.context.close()
  }
}

async function exercise(browser, url, journey, report, actor) {
  const page = await browser.newPage({ viewport: { width: 390, height: 900 } })
  page.setDefaultTimeout(8_000)
  const errors = []
  const requests = []
  page.on('pageerror', () => errors.push('uncaught page error'))
  // Capture browser responses before navigation can discard completion events.
  page.on('response', response => {
    const request = response.request()
    const path = new URL(request.url()).pathname
    if (path.startsWith('/registry/') || path.startsWith('/api/functions/')) requests.push(request)
  })
  try {
    await signInPreview(page, report, actor)
    const result = await journey(page, url)
    assert.deepEqual(errors, [])
    const name = journey.name || 'preview'
    assert.ok(requests.some(request => new URL(request.url()).pathname.startsWith('/registry/')),
      `The ${name} journey did not observe a browser Registry response.`)
    assert.ok(requests.some(request => new URL(request.url()).pathname.startsWith('/api/functions/')),
      `The ${name} journey did not observe a browser function response.`)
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

async function verifyClaimSession(report, scopes) {
  assert.ok(report.runtimeConfigs?.session, 'The business claim must use Registry Session.')
  assert.equal(report.previewActors, undefined)
  assert.deepEqual(report.signInAs, ['business-claimant', 'registrar'])
  const runtime = JSON.parse(await readFile(report.runtimeConfigs.session, 'utf8'))
  const identity = runtime.functions.serviceIdentities.find(entry => entry.role === 'claim-service')
  assert.ok(identity)
  assert.deepEqual(identity.requiredScopes?.businesses ?? [], scopes)
}

async function verifyClaimSessionAudit(report) {
  const journal = join(dirname(report.runtimeConfigs.session), 'session-audit.jsonl')
  const deadline = Date.now() + 3_000
  do {
    const audit = (await readFile(journal, 'utf8')).split('\n').slice(0, -1).map(line => JSON.parse(line))
    const records = audit.filter(entry => entry.phase === 'response').map(entry => entry.record)
      .filter(record => record.outcome === 'ok' && record.serviceRole === 'claim-service')
    if (records.some(record => record.action === 'service-token' && record.expiresAt)
      && records.some(record => record.action === 'function-swap' && record.authority === 'service')) return
    await wait(100)
  } while (Date.now() <= deadline)
  assert.fail('Registry Session did not audit the token and service swap.')
}

async function sessionClaim(browser, url, journey, report, actor) {
  await verifyClaimSession(report, ['registry:business:claim'])
  const refusal = await withPreviewFetch(browser, report, get =>
    actorCall(url, '/api/functions/claim-business', { method: 'POST' }, get), 'registrar')
  assert.equal(refusal.status, 403, 'The registrar was admitted to the claim function.')

  const result = await exercise(browser, url, journey, report, actor)
  await verifyClaimSessionAudit(report)
  return { ...result, registrarRefused: true, sessionServiceAuthority: true }
}

async function scopeFreeBusinessRead(browser, url, _journey, report, actor) {
  await verifyClaimSession(report, [])
  const listUrl = registryUrl(url, 'businesses', 'businesses', 'business-registrar')
  const { items } = await withPreviewFetch(browser, report, get => registryGet(listUrl, get), 'registrar')
  const target = items.find(item => item.domainData.legalName === claimServiceClient)
  assert.ok(target, 'The scope-free service Record was seeded.')
  const page = await browser.newPage()
  try {
    await signInPreview(page, report, actor)
    const request = page.waitForRequest('**/api/functions/claim-business')
    const answer = await page.evaluate(async ({ recordId, attempt }) => {
      const response = await fetch('/api/functions/claim-business', {
        method: 'POST',
        headers: { 'Registry-Client': 'page', 'Content-Type': 'application/json', 'Idempotency-Key': attempt },
        body: JSON.stringify({ recordId }),
      })
      return { status: response.status, body: await response.json() }
    }, { recordId: target.recordId, attempt: randomUUID() })
    assert.deepEqual(answer, { status: 200, body: { recordId: target.recordId } })
    assert.equal((await (await request).allHeaders()).authorization, undefined)
    await verifyClaimSessionAudit(report)
    return { status: answer.status, sessionServiceAuthority: true, browserBearer: false }
  } finally {
    await page.close()
  }
}

// The resident issues a code for their own party in the page, clears it from
// the screen, and the delegate redeems it in a separate signed-in context and
// reads the party's name. The resident then ends the delegation and the
// delegate's read is refused. The code, the session cookies and the response
// bodies stay out of every assertion message.
async function delegateInvitation(browser, url, _journey, report) {
  assert.ok(report.runtimeConfigs?.session, 'The delegate invitation must use Registry Session.')
  assert.equal(report.previewActors, undefined)
  assert.deepEqual([...report.signInAs].sort(), ['delegate', 'registrar', 'resident'])
  const people = {}
  const errors = []
  const requests = []
  try {
    for (const actor of ['registrar', 'resident', 'delegate']) {
      const page = people[actor] = await browser.newPage({ viewport: { width: 390, height: 900 } })
      page.setDefaultTimeout(8_000)
      page.on('pageerror', () => errors.push('uncaught page error'))
      page.on('request', request => {
        const path = new URL(request.url()).pathname
        if (path.startsWith('/registry/') || path.startsWith('/api/functions/')) requests.push(request)
      })
      await signInPreview(page, report, actor)
    }
    const call = (actor, path, init) => actorCall(url, path, init, browserFetch(people[actor]))
    const subject = async actor => (await call(actor, '/session/me')).body?.claims?.sub
    const delegate = await subject('delegate')
    assert.ok(delegate, 'The delegate has no signed-in subject.')

    // The startup journey registered one party and linked the resident's account.
    const listed = await call('registrar', '/registry/people/v1/records/people?accessProfile=registrar')
    assert.equal(listed.status, 200, 'The registrar could not list people.')
    assert.equal(listed.body?.items?.length, 1, 'The startup journey must register exactly one party.')
    const [{ recordId: party, domainData: { name } }] = listed.body.items
    assert.equal(uuid.test(party), true, 'The party ID is not a UUID.')
    const own = await call('resident', `/registry/people/v1/records/people/${party}?accessProfile=resident`)
    assert.equal(own.status, 200, 'The resident cannot read their own party.')

    const resident = people.resident
    await resident.goto(url.href)
    await resident.getByLabel('Issue as').selectOption('resident')
    await resident.getByLabel('Party UUID').fill(party)
    await resident.getByLabel("When should the delegate's access end? (UTC)").fill('2099-01-01T00:00')
    const issued = resident.waitForResponse(response => response.url().endsWith('/api/functions/issue-invitation'))
    await resident.getByRole('button', { name: 'Issue invitation' }).click()
    assert.equal((await issued).status(), 200, 'The resident could not issue an invitation.')
    const shown = resident.locator('#issued-code')
    await shown.waitFor()
    const code = await shown.textContent()
    assert.equal(/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$/u.test(code ?? ''), true, 'The page did not show a grouped code.')
    await resident.getByRole('button', { name: 'Clear code' }).click()
    assert.equal(await shown.textContent() === '', true, 'Clearing left the code on the page.')
    assert.equal(await resident.locator('#invitation').isHidden(), true, 'Clearing left the invitation shown.')

    const page = people.delegate
    await page.goto(url.href)
    const input = page.getByLabel('Invitation code')
    await input.fill(code)
    const redeemed = page.waitForResponse(response => response.url().endsWith('/api/functions/redeem-invitation'))
    const read = page.waitForResponse(response => {
      const target = new URL(response.url())
      return target.pathname === `/registry/people/v1/records/people/${party}`
        && target.searchParams.get('accessProfile') === 'delegate'
    })
    await page.getByRole('button', { name: 'Redeem invitation' }).click()
    assert.equal((await redeemed).status(), 200, 'The delegate could not redeem the code.')
    assert.equal((await read).status(), 200, "The delegate's page could not read the party.")
    await page.waitForFunction(expected => document.getElementById('redeem-status')?.textContent === expected,
      'Invitation redeemed. You represent ' + name + '.')
    assert.equal(await input.inputValue() === '', true, 'Redeeming left the code in the field.')

    // The party ends the mandate through the register; the delegate loses the read.
    const rows = await call('resident', '/registry/people/v1/records/delegations?accessProfile=resident')
    assert.equal(rows.status, 200, "The resident could not list the party's delegations.")
    const active = (rows.body?.items ?? []).filter(row => row.domainData.active && row.domainData.principal === delegate)
    assert.equal(active.length, 1, 'The redemption must create one active delegation for the delegate.')
    const ended = await call('resident', '/registry/people/v1/actions/end-delegation?accessProfile=resident', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': randomUUID() },
      body: JSON.stringify({ input: { delegation: active[0].recordId } }),
    })
    assert.equal(ended.status, 200, 'The resident could not end the delegation.')
    const refused = await call('delegate', `/registry/people/v1/records/people/${party}?accessProfile=delegate`)
    assert.equal(refused.status, 404, 'The delegate still reads the party after the delegation ended.')
    assert.equal(refused.body?.code, 'resource.not-found', 'The ended read was refused for another reason.')

    assert.deepEqual(errors, [])
    for (const request of requests) {
      const headers = await request.allHeaders()
      assert.equal(Boolean(headers.authorization), false, 'The browser sent an Authorization header.')
      assert.equal(headers['registry-client'], 'page')
    }
    return { issuedInPage: true, codeCleared: true, redeemedInPage: true, delegateRead: true,
      endedStatus: ended.status, endedReadStatus: refused.status, browserBearer: false }
  } finally {
    for (const page of Object.values(people)) await page.close()
  }
}

async function exportBundle({ rstack, devArgs, env, project, output, state }) {
  await mkdir(state, { recursive: true, mode: 0o700 })
  const report = JSON.parse(await command(rstack, devArgs('export-preview', project, '--output', output),
    { ...env, RSTACK_DEV_STATE_DIR: state }))
  assert.equal(report.status, 'exported')
  assert.equal(report.output, output)
  assert.match(report.bundleDigest, /^[0-9a-f]{64}$/u)
  assert.deepEqual(await readdir(state), [], 'The export left its build directory behind.')
  return report
}

async function exportPageOnlyPreview({ rstack, devArgs, env, project, scratch }) {
  const before = await treeDigest(project)
  const output = join(scratch, 'export-page-only')
  const state = join(scratch, 'export-page-only-state')
  const report = await exportBundle({ rstack, devArgs, env, project, output, state })
  const manifest = JSON.parse(await readFile(join(output, 'manifest.json'), 'utf8'))
  const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
  assert.deepEqual(manifest.functions, [])
  assert.equal(manifest.serviceId, 'register-business')
  assert.equal(manifest.declarationDigest, sha256(await readFile(join(project, 'service.yaml'))))
  assert.equal(manifest.declarationDigest, report.declarationDigest)
  assert.deepEqual(JSON.parse(await readFile(join(output, 'access-report.json'), 'utf8')), {
    apiVersion: 'id.registrystack.org/formats/rstack/access-report/v1alpha1', kind: 'RStackAccessReport',
    reportVersion: 1, declarationDigest: `sha256:${manifest.declarationDigest}`, identities: [], functions: [],
  })
  const staticOutput = 'project/web/dist'
  assert.equal(manifest.staticOutput, staticOutput)
  const files = ['access-report.json', 'manifest.json',
    ...['app.js', 'index.html', 'service.css'].map(name => `${staticOutput}/${name}`)]
  assert.deepEqual(report.files, files)
  const entries = (await readdir(output, { recursive: true, withFileTypes: true })).map(entry => {
    const path = relative(output, join(entry.parentPath, entry.name))
    assert.ok(files.includes(path) ? entry.isFile() : entry.isDirectory(), `Unexpected bundle entry type for ${path}.`)
    return path
  })
  assert.deepEqual(entries.sort(), [...files, 'project', 'project/web', staticOutput].sort())
  // The bundle digest hashes the compact JSON array of file hashes in path byte order.
  const hashes = await Promise.all(files.map(async file => [file, sha256(await readFile(join(output, file)))]))
  assert.equal(sha256(JSON.stringify(hashes)), report.bundleDigest)
  assert.equal(await treeDigest(project), before, 'The export modified the authored project.')
  return { exported: true, bundleDigest: report.bundleDigest }
}

// Drive the exported handlers against a loopback product door so the generated
// clients see upstream failures that the live BReg journeys cannot produce.
async function checkProductFailures(businessOutput, medicalOutput) {
  let sendReply
  const peer = createServer((request, response) => {
    request.resume()
    request.once('end', () => {
      if (request.url === '/registry-call-pass') response.writeHead(204).end()
      else sendReply(response, request)
    })
  })
  peer.listen(0, '127.0.0.1')
  await once(peer, 'listening')
  const productsUrl = '127.0.0.1:' + peer.address().port
  const recordId = randomUUID()
  const failures = [
    ['unauthorized', response => response.writeHead(401).end(), 502, 'function.upstream-failed', null, true],
    ['validated unauthorized', (response, request) => {
      const traceparent = request.headers.traceparent
      assert.match(traceparent, /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/u)
      response.writeHead(401, {
        'content-type': 'application/problem+json', 'www-authenticate': 'Bearer', traceparent,
      }).end(JSON.stringify({
        type: 'https://id.registrystack.org/problems/registry-breg/authentication/refused',
        title: 'Unauthorized', status: 401, detail: 'The bearer token or delivery signature was not accepted.',
        code: 'authentication.refused', traceId: traceparent.split('-')[1],
      }))
    }, 502, 'function.upstream-failed', null, false],
    ['busy', response => response.writeHead(429, { 'retry-after': '7' }).end(), 503, 'function.busy', '7', true],
    ['unvalidated', response => response.writeHead(422, { 'content-type': 'application/problem+json' }).end('{"status":422}'), 502, null, null],
    ['incomplete', response => {
      response.writeHead(422, { 'content-type': 'application/problem+json', 'content-length': '1024' })
      response.write('{"status":')
      setImmediate(() => response.destroy())
    }, 502, null, null],
  ]
  const outcomes = []
  const expected = []
  try {
    for (const [output, name, body] of [
      [businessOutput, 'register-business', { legalName: 'Example Company', registrationNumber: 'BR-TEST-001' }],
      [medicalOutput, 'renew', { licenceId: recordId, reviewedExpiresOn: '2027-06-30',
        preconditions: { licenceId: { ifMatch: '"example-revision"' } } }],
    ]) {
      const manifest = JSON.parse(await readFile(join(output, 'manifest.json'), 'utf8'))
      const { default: handler } = await import(pathToFileURL(join(output, 'functions', name + '.mjs')).href)
      const caller = { kind: 'person', via: 'page', person: {
        subject: 'example', issuer: 'https://issuer.example', signInKind: 'holder', claims: {},
      } }
      for (const [label, write, status, code, retryAfter, outcomeUnknown] of failures) {
        sendReply = write
        const answer = await handler.handle(new Request('http://127.0.0.1/api/functions/' + name, {
          method: 'POST', body: JSON.stringify(body), headers: {
            'registry-call-id': randomUUID().replaceAll('-', ''), 'registry-call-timeout': '3000',
            'registry-call-pass': 'rsp1_abcdefgh_' + 'A'.repeat(43),
            'registry-call-caller': Buffer.from(JSON.stringify(caller)).toString('base64url'),
            'idempotency-key': randomUUID(), 'content-type': 'application/json',
          },
        }), { productsUrl, secrets: {}, connections: {}, bundleDigest: 'b'.repeat(64),
          declarationDigest: manifest.declarationDigest, serviceId: manifest.serviceId,
          limits: { timeoutSeconds: 3, bodyBytes: 65536 }, log() {} })
        const problem = await answer.json()
        outcomes.push([name, label, answer.status, problem.code ?? null, answer.headers.get('retry-after'),
          answer.headers.get('registry-function-outcome'), problem.outcomeUnknown])
        expected.push([name, label, status, code, retryAfter, outcomeUnknown === false ? null : 'unknown', outcomeUnknown])
      }
    }
    assert.deepEqual(outcomes, expected)
  } finally {
    await new Promise(resolve => peer.close(resolve))
  }
}

// Export the business-registration preview twice, from two copies of the
// project at different paths and from state directories at different depths,
// and require identical bytes, one digest, no host path in any exported file,
// a refused existing output, and a reference host that serves the bundle as
// exported under the digest rstack printed. The same host also serves the
// medical-renewal export, whose page is /check.html rather than index.html.
export async function exportPreview({ rstack, devArgs, env, project, copy, medical, scratch }) {
  const before = await treeDigest(project)
  const exports = []
  for (const [name, source, state] of [
    ['first', project, join(scratch, 'export-first-state')],
    ['second', copy, join(scratch, 'export', 'deeper', 'second-state')],
  ]) {
    const output = join(scratch, `export-${name}`)
    const report = await exportBundle({ rstack, devArgs, env, project: source, output, state })
    exports.push({ output, report })
  }
  const [first, second] = exports
  assert.equal(first.report.bundleDigest, second.report.bundleDigest)
  assert.deepEqual(first.report.files, second.report.files)
  for (const file of first.report.files) {
    assert.ok((await readFile(join(first.output, file))).equals(await readFile(join(second.output, file))), file)
  }
  const manifest = await readFile(join(first.output, 'manifest.json'), 'utf8')
  const accessPath = join(first.output, 'access-report.json')
  const accessBytes = await readFile(accessPath)
  const access = JSON.parse(accessBytes)
  const serviceFile = join(project, 'service.yaml')
  assert.equal(accessBytes.toString('utf8'), await command(rstack,
    ['service', 'access-report', serviceFile, '--format', 'json'], env))
  const comparison = JSON.parse(await command(rstack,
    ['service', 'access-report', serviceFile, '--against', accessPath, '--format', 'json'], env))
  assert.deepEqual(comparison, { ...access, changes: [] })
  assert.equal(access.declarationDigest, `sha256:${first.report.declarationDigest}`)
  const check = JSON.parse(await command(rstack, devArgs('check', project), env))
  assert.deepEqual(check.functionAccess, access.functions)
  const human = await command(rstack, devArgs('check', project).slice(0, -2), env)
  const accessLines = human.split('\n').filter(line => line.startsWith('  Function '))
  assert.equal(accessLines.length, access.functions.length)
  for (const [index, entry] of access.functions.entries()) {
    assert.ok(accessLines[index].startsWith(`  Function ${entry.id} | `))
  }
  assert.equal(first.report.declarationDigest, createHash('sha256')
    .update(await readFile(join(project, 'service.yaml'))).digest('hex'))
  assert.equal(JSON.parse(manifest).declarationDigest, first.report.declarationDigest)
  // Each function is an item: its module, secrets and limits. The bundle
  // names the service.
  assert.equal(JSON.parse(manifest).serviceId, 'register-business')
  assert.deepEqual(JSON.parse(manifest).functions, ['claim-business', 'register-business'].map(id => ({
    id, entry: `functions/${id}.mjs`, secrets: [],
    timeoutSeconds: 10, bodyBytes: 1048576, concurrency: { perCaller: 8, total: 32 },
  })))
  const hostPaths = [scratch, basename(scratch), homedir(), project, copy]
  for (const { output, report } of exports) {
    for (const file of report.files) {
      const text = await readFile(join(output, file), 'latin1')
      for (const path of hostPaths) assert.ok(!text.includes(path), `${file} names the host path ${path}.`)
      // A bundler path comment that climbs out of the staged project names
      // the host's directories.
      assert.doesNotMatch(text, /^\s*\/\/ (?:\.\.\/)+/mu, `${file} has a path comment outside the build.`)
    }
  }
  await assert.rejects(command(rstack, devArgs('export-preview', project, '--output', first.output), env))
  const withoutPreview = fileURLToPath(new URL('../../breg/examples/minimal/', import.meta.url))
  const refusal = join(scratch, 'export-without-preview')
  await assert.rejects(execute(rstack, devArgs('export-preview', withoutPreview, '--output', refusal), { env }),
    error => JSON.parse(error.stdout).error.message.includes('declares no preview'))
  await assert.rejects(stat(refusal), { code: 'ENOENT' })
  assert.equal(await treeDigest(project), before, 'The export modified the authored project.')

  const { bundleDigest, startHost } = await installReferenceHost(join(scratch, 'reference-host'))
  assert.equal(await bundleDigest(first.output), first.report.bundleDigest)
  try {
    await writeFile(accessPath, Buffer.concat([accessBytes, Buffer.from('\n')]))
    assert.notEqual(await bundleDigest(first.output), first.report.bundleDigest)
  } finally {
    await writeFile(accessPath, accessBytes)
  }
  const kept = join(project, 'access-report.txt')
  const staleExport = join(scratch, 'export-stale-access-report')
  await writeFile(kept, 'stale synthetic report\n', { flag: 'wx' })
  try {
    await assert.rejects(execute(rstack, devArgs('export-preview', project, '--output', staleExport), { env }),
      error => error.code === 1 && JSON.parse(error.stdout).error.message.includes('rstack.service.access-report-stale'))
    await assert.rejects(stat(staleExport), { code: 'ENOENT' })
  } finally {
    await rm(kept)
  }
  // These checks serve static bytes and refuse anonymous calls. No request
  // reaches the product door.
  const referenceOptions = {
    functionsPort: 0, pagesPort: 0, publicOrigin: 'https://preview.example', productsUrl: '127.0.0.1:1',
    report: () => {},
  }
  const served = await startHost(first.output, first.report.bundleDigest, referenceOptions)
  try {
    const page = await fetch(served.pagesOrigin, { signal: AbortSignal.timeout(2_000) })
    assert.equal(page.status, 200)
    const staticOutput = JSON.parse(manifest).staticOutput
    assert.ok(Buffer.from(await page.arrayBuffer()).equals(await readFile(join(first.output, staticOutput, 'index.html'))))
    const anonymous = await fetch(new URL('/api/functions/register-business', served.functionsOrigin), {
      method: 'POST',
      signal: AbortSignal.timeout(2_000),
    })
    // The private reference listener relies on Session to supply call
    // headers. The binding refuses a direct request before invoking the handler.
    const problem = await anonymous.json()
    assert.deepEqual([anonymous.status, problem.code, problem.outcomeUnknown], [500, 'function.failed', false])
  } finally {
    await served.close()
  }

  const medicalOutput = join(scratch, 'export-medical-renewal')
  const medicalReport = await exportBundle({
    rstack, devArgs, env, project: medical, output: medicalOutput, state: join(scratch, 'export-medical-state'),
  })
  const medicalManifest = JSON.parse(await readFile(join(medicalOutput, 'manifest.json'), 'utf8'))
  assert.equal(medicalManifest.preview.page, '/check.html')
  await checkProductFailures(first.output, medicalOutput)
  const medicalHost = await startHost(medicalOutput, medicalReport.bundleDigest, referenceOptions)
  try {
    const page = await fetch(medicalHost.pagesOrigin, { signal: AbortSignal.timeout(2_000) })
    assert.equal(page.status, 200)
    const pageBytes = await readFile(join(medicalOutput, medicalManifest.staticOutput, 'check.html'))
    assert.ok(Buffer.from(await page.arrayBuffer()).equals(pageBytes), 'The host must serve the preview page at /.')
    for (const path of ['/confirmation.html', '/assets/govbb.css']) {
      const asset = await fetch(medicalHost.pagesOrigin + path, { signal: AbortSignal.timeout(2_000) })
      assert.equal(asset.status, 200, path)
      await asset.body?.cancel()
    }
    const anonymous = await fetch(new URL('/api/functions/renew', medicalHost.functionsOrigin), {
      method: 'POST',
      signal: AbortSignal.timeout(2_000),
    })
    const problem = await anonymous.json()
    assert.deepEqual([anonymous.status, problem.code, problem.outcomeUnknown], [500, 'function.failed', false])
  } finally {
    await medicalHost.close()
  }
  return { name: 'business-registration', exported: true, bundleDigest: first.report.bundleDigest }
}

async function withDevUiPreview(project, dev, drive, application = report => report.application) {
  const report = await dev('start', project, '--ttl', '5m')
  try {
    const origin = loopback(application(report)).origin
    await drive(report, origin)
  } finally {
    await dev('stop', report.run_id, '--clean')
  }
}

async function devUiPreview(project, browser, dev) {
  const ui = join(project, 'web')
  const reservation = createServer().listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  const port = reservation.address().port
  await new Promise(resolve => reservation.close(resolve))
  await replaceIn(join(project, 'service.yaml'), '  output: dist\n',
    `  output: dist\n  dev:\n    command: [node, dev-server.mjs, "${port}"]\n    url: http://127.0.0.1:${port}/staff/\n`)
  await replaceIn(join(project, 'dev.yaml'), 'journeyFile:', `  second-registrar:
    subject: 00000000-0000-4000-8000-000000000209
    client: business-registrar
    roles: [registrar]
    claims:
      breg:
        registry_office: central
journeyFile:`)
  await replaceIn(join(project, 'dev.yaml'), /^preview:\n[\s\S]*$/mu, `preview:
  page: /
  actors:
    registrar:
      breg:
        get: [/v1/records/businesses]
    second-registrar:
      breg:
        get: [/v1/records/businesses]
    business-claimant:
      breg:
        get: ["/v1/records/businesses/{recordId}"]
`)
  // A framework does not need the built-in page source or static directory.
  await rm(join(ui, 'src'), { recursive: true })
  await rm(join(ui, 'public'), { recursive: true })
  await writeFile(join(ui, 'dev-server.mjs'), `
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import { fileURLToPath } from 'node:url'
assert.equal(process.cwd() + '/', fileURLToPath(new URL('.', import.meta.url)))
// macOS adds its text encoding hint when the child starts.
assert.deepEqual(Object.keys(process.env)
  .filter(key => process.platform !== 'darwin' || key !== '__CF_USER_TEXT_ENCODING').sort(), ['HOME', 'PATH'])
const server = createServer((req, res) => {
  assert.equal(req.headers.authorization, undefined)
  assert.equal(req.headers.cookie, undefined)
  if (req.url === '/exit') {
    console.error('fixture dev server exited')
    process.exit(23)
  }
  if (req.url !== '/staff/') {
    res.writeHead(404).end()
    return
  }
  res.setHeader('content-type', 'text/html')
  res.setHeader('set-cookie', 'fixture=discard')
  res.end('<p>Dev UI /staff/</p>')
})
server.on('upgrade', (req, socket) => {
  assert.equal(req.headers.authorization, undefined)
  assert.equal(req.headers.cookie, undefined)
  const accept = createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
  socket.write('HTTP/1.1 101 Switching Protocols\\r\\nConnection: Upgrade\\r\\nUpgrade: websocket\\r\\nSec-WebSocket-Accept: ' + accept + '\\r\\n\\r\\n')
  socket.end(Buffer.from([0x81, 2, 111, 107]))
})
server.listen(Number(process.argv[2]), '127.0.0.1')
`)
  const upstream = `http://127.0.0.1:${port}`
  for (const invalid of [undefined, 'not a URL']) {
    let started
    let cleaned = false
    try {
      await assert.rejects(withDevUiPreview(project, dev, () => {
        assert.fail('An invalid application address reached the browser driver.')
      }, report => {
        started = report
        return invalid
      }), { code: 'ERR_INVALID_URL' })
      assert.equal(started.status, 'ready')
      await assert.rejects(fetch(upstream + '/staff/', { signal: AbortSignal.timeout(2_000) }), { name: 'TypeError' })
      assert.equal((await command('docker', ['volume', 'ls', '-q', '--filter', `name=${started.database.volume}`])).trim(), '',
        'An invalid report must release its disposable database volume.')
      cleaned = true
    } finally {
      if (started && !cleaned) await dev('stop', started.run_id, '--clean')
    }
  }
  await withDevUiPreview(project, dev, async (report, origin) => {
    const page = await browser.newPage()
    const requestStatus = (path, headers) => new Promise((resolve, reject) => {
      const pending = request(origin + path, { headers }, response => {
        response.resume()
        resolve(response.statusCode)
      })
      pending.on('upgrade', (_, socket) => {
        socket.destroy()
        reject(new Error('The gateway admitted a refused websocket.'))
      })
      pending.on('error', reject)
      pending.setTimeout(2_000, () => pending.destroy(new Error('Gateway did not answer.')))
      pending.end()
    })
    try {
      assert.deepEqual(report.signInAs, ['business-claimant', 'registrar', 'second-registrar'])
      assert.equal(report.previewActors, undefined)
      assert.equal(await requestStatus('/', {}), 302)
      for (const actor of report.signInAs) {
        await page.context().clearCookies()
        await signInPreview(page, report, actor)
        const response = await page.goto(origin)
        assert.equal(response.status(), 200)
        assert.equal(response.headers()['content-security-policy'], undefined)
        assert.equal(response.headers()['set-cookie'], undefined)
        assert.equal(await page.locator('p').textContent(), 'Dev UI /staff/')
        assert.equal(await page.evaluate(() => new Promise((resolve, reject) => {
          const socket = new WebSocket(location.origin.replace('http:', 'ws:') + '/hmr')
          socket.onmessage = event => resolve(event.data)
          socket.onerror = reject
          setTimeout(() => reject(new Error('HMR socket did not answer')), 2_000)
        })), 'ok')
      }
      const authorised = await browserFetch(page)(origin, {
        headers: { Authorization: 'Bearer fixture-canary' },
      })
      assert.equal(authorised.status, 200)
      assert.equal(await requestStatus('/', { Host: 'foreign.invalid' }), 403)
      assert.equal(await requestStatus('/hmr', {
        Origin: 'http://foreign.invalid', Connection: 'Upgrade', Upgrade: 'websocket',
        'Sec-WebSocket-Key': randomBytes(16).toString('base64'), 'Sec-WebSocket-Version': '13',
      }), 403)
      const registry = '/registry/businesses/v1/records/businesses'
      assert.equal(await requestStatus(registry, {}), 403)
      assert.equal(await requestStatus(registry, { 'Registry-Client': 'page', Origin: 'http://foreign.invalid' }), 403)
      assert.equal(await requestStatus(registry, { 'Registry-Client': 'page', Accept: 'application/json' }), 401)
      assert.equal((await browserFetch(page)(new URL(registry, origin), {
        headers: { 'Registry-Client': 'page', Accept: 'application/json' },
      })).status, 200)
    } finally {
      await page.close()
    }
  })
  await assert.rejects(fetch(upstream, { signal: AbortSignal.timeout(2_000) }), { name: 'TypeError' })
  const failed = await dev('start', project, '--ttl', '5m')
  try {
    await assert.rejects(fetch(upstream + '/exit', { signal: AbortSignal.timeout(2_000) }), { name: 'TypeError' })
    const retained = join(dirname(dirname(failed.logs)), 'failed', failed.run_id, 'logs')
    const uiLog = join(retained, 'ui-dev-runtime.log')
    const supervisorLog = join(retained, 'supervisor.log')
    for (let attempt = 0; attempt < 100; attempt++) {
      if (await Promise.all([stat(uiLog), stat(supervisorLog)]).catch(error => {
        if (error.code !== 'ENOENT') throw error
      })) break
      await new Promise(resolve => setTimeout(resolve, 100))
    }
    const log = await readFile(uiLog, 'utf8')
    assert.match(log, /fixture dev server exited/u)
    const supervisor = await readFile(supervisorLog, 'utf8')
    assert.match(supervisor, /ui\.dev\.command exited/u)
    await assert.rejects(fetch(failed.application, { signal: AbortSignal.timeout(2_000) }), { name: 'TypeError' })
    assert.equal((await command('docker', ['volume', 'ls', '-q', '--filter', `name=${failed.database.volume}`])).trim(),
      failed.database.volume, 'The managed volume should survive an exit after readiness.')
  } finally {
    await dev('stop', failed.run_id, '--clean')
  }
  console.log('Dev UI served pages and WebSockets at one signed-in address, kept API checks, and cleaned up on stop and exit.')
}

export const referenceHostFiles = Object.freeze([
  'package.json',
  'package-lock.json',
  'host.mjs',
  'migrations.mjs',
  'store.mjs',
  'static-types.json',
  'egress-fetch.mjs',
])

async function installReferenceHost(host) {
  await mkdir(host)
  for (const name of referenceHostFiles) {
    await cp(join(referenceHost, name), join(host, name))
  }
  await command('npm', ['ci', '--prefix', host, '--ignore-scripts', '--no-audit', '--no-fund'])

  return import(pathToFileURL(join(host, 'host.mjs')).href)
}

async function checkBuiltReload(browser, dev, report, source, versions, broken, { watched = true } = {}) {
  const { run_id: runId } = report
  const origin = loopback(report.application)
  const page = await browser.newPage()
  const events = '/_rstack/events'
  const generation = async () => {
    const result = await actorCall(origin, events, {}, browserFetch(page))
    assert.equal(result.status, 200)
    return result.body
  }
  const original = await readFile(source, 'utf8')
  try {
    for (const options of [{}, { headers: { 'Registry-Client': 'page', Origin: 'https://other.example' } }]) {
      assert.equal((await fetch(new URL(events, origin), options)).status, 403)
    }
    await signInPreview(page, report, 'registrar')
    let loads = 0
    page.on('load', () => { loads++ })
    async function title(text) {
      await page.waitForFunction(expected => document.title === expected, text, { timeout: 30_000 })
      await page.waitForLoadState('load')
    }
    await page.goto(origin.href)
    await title(versions[0])
    assert.equal(await generation(), 1)
    // The watcher keeps the pre-build file stamp. A truncate followed by a
    // write can look like two saves, so publish each complete edit by rename.
    await replaceFile(source, original.replace(versions[0], versions[1]))
    if (!watched) {
      assert.equal(await page.locator('script[src^="/_rstack/reload.js"]').count(), 0)
      await page.waitForTimeout(1700)
      assert.equal(await generation(), 1)
      assert.equal(await page.title(), versions[0])
      assert.equal(loads, 1)
      return
    }
    await title(versions[1])
    assert.equal(await generation(), 2, `${versions[1]} should activate generation 2.`)
    assert.equal(loads, 2, `${versions[1]} should reload the page once.`)
    await replaceFile(source, broken)
    let failed
    for (let attempt = 0; attempt < 60 && !failed; attempt++) {
      const status = await dev('status', runId)
      failed = status.functionReload?.buildError
      if (!failed) await page.waitForTimeout(500)
    }
    assert.ok(failed, 'The broken build never appeared in dev status.')
    assert.equal(await generation(), 2, `The broken build should keep ${versions[1]} active.`)
    assert.equal(await page.title(), versions[1])
    assert.equal(loads, 2, 'The broken build should not reload the page.')
    await replaceFile(source, original.replace(versions[0], versions[2]))
    await title(versions[2])
    // The failed build consumes attempt 3 without activating it.
    assert.equal(await generation(), 4, `${versions[2]} should activate generation 4.`)
    assert.equal((await dev('status', runId)).functionReload.buildError, undefined)
    assert.equal(loads, 3, `${versions[2]} should reload the page once.`)
    await page.waitForTimeout(1700)
    assert.equal(await generation(), 4, `${versions[2]} should remain at generation 4.`)
    assert.equal(loads, 3, `${versions[2]} reloaded again after recovery.`)
  } finally {
    await page.close()
    await replaceFile(source, original)
  }
}

async function builtUiPreview(project, scratch, browser, dev) {
  const ui = join(project, 'web')
  const service = join(project, 'service.yaml')
  const original = await readFile(service, 'utf8')
  const fonts = [['.woff', 'font/woff'], ['.woff2', 'font/woff2'], ['.ttf', 'font/ttf'], ['.otf', 'font/otf']]
    .map(([extension, type]) => ['main' + extension, type])
  async function checkAssets(origin, get = fetch) {
    for (const [file, type] of fonts) {
      const response = await get(new URL('/' + file, origin), { signal: AbortSignal.timeout(5_000) })
      assert.equal(response.status, 200, file)
      assert.equal(response.headers.get('content-type'), type, file)
      assert.equal(await response.text(), file)
    }
    const adjacent = await get(new URL('/apiary/theme.css', origin), { signal: AbortSignal.timeout(5_000) })
    assert.equal(adjacent.status, 200)
    assert.match(await adjacent.text(), /green/u)
    for (const file of ['notes.txt', 'module.wasm', 'api/theme.css', 'registry/theme.css', '_rstack/theme.css']) {
      const response = await get(new URL('/' + file, origin), {
        headers: { 'Registry-Client': 'page' }, signal: AbortSignal.timeout(5_000),
      })
      assert.equal(response.status, 404, file)
    }
  }
  const build = '  build: [node, build-ui.cjs, "literal argument"]\n'
  const frontend = (command, port = 5173) => `  dev:\n    command: [node, ${command}]\n    url: http://127.0.0.1:${port}/\n`
  const author = extra => writeFile(service, original.replace('  output: dist\n', '  output: dist\n' + build + extra))
  const entry = join(ui, 'src/page.ts')
  const originalEntry = await readFile(entry, 'utf8')
  await writeFile(entry, originalEntry + '\ndocument.title = "Built original"\n')
  const builtIn = await dev('start', project, '--ttl', '5m')
  try {
    const publicAsset = await fetch(new URL('/app.js', builtIn.application), { redirect: 'error' })
    assert.equal(publicAsset.status, 200, 'A packaged asset outside the page must stay public.')
    assert.equal(publicAsset.headers.get('authorization'), null)
    await publicAsset.body?.cancel()
    await withPreviewFetch(browser, builtIn, async get => {
      const page = await get(builtIn.application, { signal: AbortSignal.timeout(5_000) })
      assert.equal(page.status, 200)
      assert.match(page.headers.get('content-security-policy'), /default-src 'self'/u)
      assert.match(await page.text(), /app\.js/u)
      await registryGet(new URL('/registry/businesses/v1/records/businesses', builtIn.application), get)
    }, 'registrar')
    await checkBuiltReload(browser, dev, builtIn, entry, ['Built original', 'Built edited', 'Built recovered'], 'const broken = ;')
  } finally {
    await dev('stop', builtIn.run_id, '--clean')
  }
  await rm(join(ui, 'src'), { recursive: true })
  await rm(join(ui, 'public'), { recursive: true })
  const declaredSource = join(ui, 'title.txt')
  await writeFile(declaredSource, 'Declared original')
  await writeFile(join(ui, 'build-ui.cjs'), `
const assert = require('node:assert/strict')
const fs = require('node:fs')
assert.equal(process.cwd(), __dirname)
assert.deepEqual(Object.keys(process.env)
  .filter(key => process.platform !== 'darwin' || key !== '__CF_USER_TEXT_ENCODING').sort(), ['HOME', 'PATH'])
assert.equal(process.argv[2], 'literal argument')
fs.mkdirSync('dist', { recursive: true })
const title = fs.readFileSync('title.txt', 'utf8')
fs.writeFileSync('dist/index.html', '<title>' + title + '</title><p>Declared preview build</p><link rel="stylesheet" href="/test.css">')
if (title === 'broken') process.exit(1)
fs.writeFileSync('dist/test.css', 'p { color: green }')
fs.mkdirSync('dist/apiary', { recursive: true })
fs.writeFileSync('dist/apiary/theme.css', 'p { color: green }')
for (const name of ${JSON.stringify(fonts.map(([file]) => file))}) fs.writeFileSync('dist/' + name, name)
if (fs.existsSync('add-unserved')) {
  fs.writeFileSync('dist/notes.txt', 'unserved')
  fs.writeFileSync('dist/module.wasm', 'unserved')
  for (const prefix of ['api', 'registry', '_rstack']) {
    fs.mkdirSync('dist/' + prefix, { recursive: true })
    fs.writeFileSync('dist/' + prefix + '/theme.css', 'body { color: red }')
  }
  fs.mkdirSync('dist/invalid path', { recursive: true })
  fs.writeFileSync('dist/invalid path/valid.css', 'unserved')
}
`)
  async function checkStart({ pageOnly = false } = {}, ...options) {
    const report = await dev('start', project, '--ttl', '5m', ...options)
    try {
      await withPreviewFetch(browser, report, async get => {
        const page = await get(report.application, { signal: AbortSignal.timeout(5_000) })
        assert.equal(page.status, 200)
        assert.match(page.headers.get('content-security-policy'), /default-src 'self'/u)
        assert.match(await page.text(), /Declared preview build/u)
        const css = await get(new URL('/test.css', report.application), { signal: AbortSignal.timeout(5_000) })
        assert.equal(css.status, 200)
        assert.match(await css.text(), /green/u)
        await registryGet(new URL('/registry/businesses/v1/records/businesses', report.application), get)
        await checkAssets(report.application, get)
        if (pageOnly) {
          const origin = new URL(report.application)
          assert.equal((await actorCall(origin, '/api/functions/register-business', {}, get)).status, 404)
        }
      }, 'registrar')
      if (pageOnly) {
        assert.ok(report.runtimeConfigs?.session, 'The page-only preview must run through Session.')
        const checked = await readFile(service, 'utf8')
        const waitForWiringStatus = async expected => {
          const deadline = Date.now() + 8_000
          do {
            const { functionReload } = await dev('status', report.run_id)
            if (functionReload?.generation === 1 && functionReload.restartNeeded === expected) return
            await wait(150)
          } while (Date.now() <= deadline)
          assert.fail(expected
            ? 'A page-only Session preview did not report the frontend wiring change.'
            : 'Restoring the checked frontend wiring did not clear the restart notice.')
        }
        try {
          await replaceIn(service, '"additional build input"', '"changed build input"')
          await waitForWiringStatus('restart needed: service declaration changed')
        } finally {
          await writeFile(service, checked)
        }
        await waitForWiringStatus(undefined)
      }
      await checkBuiltReload(browser, dev, report, declaredSource,
        ['Declared original', 'Declared edited', 'Declared recovered'], 'broken', { watched: !options.includes('--no-watch') })
    } finally {
      await dev('stop', report.run_id, '--clean')
    }
  }
  if (process.platform === 'linux') {
    await author(frontend('must-not-launch.cjs'))
    await checkStart({}, '--strict')
  }
  await author('')
  const deploymentDigest = createHash('sha256').update(await readFile(service)).digest('hex')
  const exports = []
  for (const [index, extra] of [frontend('must-not-launch.cjs'), frontend('changed.cjs', 5174), ''].entries()) {
    await author(extra)
    if (index === 1) await writeFile(join(ui, 'add-unserved'), '')
    const directory = join(scratch, `built-export-${index}`)
    const report = await dev('export-preview', project, '--output', directory)
    const manifest = JSON.parse(await readFile(join(directory, 'manifest.json'), 'utf8'))
    assert.equal(report.declarationDigest, deploymentDigest)
    assert.equal(manifest.declarationDigest, deploymentDigest)
    exports.push({ directory, report })
  }
  for (const { directory, report } of exports.slice(1)) {
    assert.equal(report.bundleDigest, exports[0].report.bundleDigest)
    assert.deepEqual(report.files, exports[0].report.files)
    for (const file of report.files) {
      assert.deepEqual(await readFile(join(directory, file)), await readFile(join(exports[0].directory, file)), file)
    }
  }
  const published = join(scratch, 'built-export-2')
  const assets = join(published, 'project/web/dist')
  const files = await readdir(assets)
  for (const [file] of fonts) assert.ok(files.includes(file), file)
  for (const file of ['notes.txt', 'module.wasm', 'invalid path', 'api', 'registry', '_rstack']) {
    assert.ok(!files.includes(file), file)
  }
  const { bundleDigest, startHost } = await installReferenceHost(join(scratch, 'built-reference-host'))
  assert.equal(await bundleDigest(published), exports[2].report.bundleDigest)
  const host = await startHost(published, exports[2].report.bundleDigest, {
    functionsPort: 0, pagesPort: 0, publicOrigin: 'https://preview.example', productsUrl: '127.0.0.1:1',
    report: () => {},
  })
  try {
    await checkAssets(host.pagesOrigin)
    assert.doesNotMatch(await (await fetch(host.pagesOrigin)).text(), /_rstack\/reload/u)
  } finally {
    await host.close()
  }
  await replaceIn(service, 'literal argument"]', 'literal argument", "additional build input"]')
  const changed = await dev('export-preview', project, '--output', join(scratch, 'built-export-changed'))
  assert.equal(changed.declarationDigest, createHash('sha256').update(await readFile(service)).digest('hex'))
  assert.notEqual(changed.declarationDigest, deploymentDigest)
  assert.notEqual(changed.bundleDigest, exports[0].report.bundleDigest)
  await checkStart({}, '--no-watch')
  await rm(join(project, 'functions'), { recursive: true })
  await replaceIn(service, /^functions:\n(?: {2}.*\n)+/mu, '')
  await checkStart({ pageOnly: true })
  console.log('Both built paths reloaded and recovered in Chromium. The page-only run kept its protected reads, and --no-watch kept the initial page.')
  console.log('Built previews and the reference host served the same fonts, and unserved assets left the export unchanged.')
}

// Group only source-build smoke. Keep the examples together: they compare
// volumes, reuse the exported reference host and rebuild the same project.
const sourceGroups = {
  ui: ['built-ui', 'dev-ui'],
  review: ['current-source', 'current-source-esignet'],
  'sign-in': ['esignet', 'shared-sign-in'],
  examples: ['examples', 'rebuild'],
  failures: ['function-free', 'failed-start'],
}

export function previewPlan(selector, managed = false) {
  if (selector === undefined) return managed ? ['examples'] : Object.values(sourceGroups).flat()
  if (selector.startsWith('--group=')) {
    assert.ok(!managed, 'Preview groups need the source-build product binaries.')
    const group = selector.slice('--group='.length)
    assert.ok(Object.hasOwn(sourceGroups, group), 'Unknown preview group.')
    return [...sourceGroups[group]]
  }
  if (selector === '--built-ui' || selector === '--dev-ui') return [selector.slice(2)]
  assert.ok(['--current-source', '--current-source-esignet', '--current-source-page-as-service',
    '--esignet', '--public-functions'].includes(selector), 'Unknown preview selector.')
  assert.ok(!managed, 'This preview needs the source-build product binaries.')
  return [selector.slice(2)]
}

async function main() {
  const args = process.argv.slice(2)
  const inputs = args.filter(isAbsolute)
  const selectors = args.filter(input => !isAbsolute(input))
  assert.ok(inputs.length === 3 && selectors.length <= 1,
    'Usage: node test-service-previews.mjs /absolute/rstack /absolute/playwright/index.mjs /absolute/client.tgz '
      + '[--dev-ui | --built-ui | --current-source | --current-source-esignet | --current-source-page-as-service '
      + `| --esignet | --public-functions | --group=<${Object.keys(sourceGroups).join('|')}>]`)
  const [rstack, browserModule, clientTarball] = inputs
  const examples = process.env.RSTACK_PREVIEW_EXAMPLES_DIR ?? sourceExamples
  const roots = [process.env.RSTACK_PREVIEW_INSTALL_ROOT, process.env.RSTACK_PREVIEW_BIN_DIR]
  const managed = roots.some(value => value !== undefined)
  const [selector] = selectors
  const plan = previewPlan(selector, managed)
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
    for (const name of ['BREG', 'BREGCTL', 'CASEWORK', 'CASEWORKCTL', 'COORDINATOR', 'COORDINATORCTL', 'DOCUMENTS', 'DOCUMENTSCTL', 'SESSION']) {
      delete env[`RSTACK_${name}_BIN`]
    }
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
  async function mixedSignInLivePreview(project) {
    const viteBin = join(dirname(dirname(browserModule)), 'vite', 'bin', 'vite.js')
    assert.ok((await stat(viteBin)).isFile(), 'The live mixed-kind browser test requires vite beside playwright-core.')
    const liveProject = join(scratch, basename(project) + '-live-vite')
    await cp(project, liveProject, { recursive: true, verbatimSymlinks: true })
    const reservation = createServer().listen(0, '127.0.0.1')
    await once(reservation, 'listening')
    const vitePort = reservation.address().port
    await new Promise(resolve => reservation.close(resolve))
    const service = join(liveProject, 'service.yaml')
    const sessionFile = join(liveProject, 'session.yaml')
    const planFile = join(liveProject, 'dev.yaml')
    const remedy = 'Set match: exact on the root page so / belongs to that page and '
      + "the development server's files are shared by the signed-in pages, or remove ui.dev to start the built preview."
    await replaceIn(service, '  output: dist\n', `  output: dist
  dev:
    command: [node, ${JSON.stringify(viteBin)}, --host, 127.0.0.1, --port, "${vitePort}", --strictPort]
    url: http://127.0.0.1:${vitePort}/
`)
    try {
      // (i) Prefix root with another sign-in kind is refused at /pages/0/match in the Session file.
      for (const action of ['check', 'start']) {
        await assert.rejects(execute(rstack, devArgs(action, liveProject), { env, timeout: 30_000 }), error => {
          assert.ok(Number.isInteger(error.code) && error.code !== 0, `rstack dev ${action} did not refuse the prefix-root live preview.`)
          const output = error.stdout + error.stderr
          assert.ok(output.includes('session.yaml'), `rstack dev ${action} did not point at session.yaml.`)
          assert.ok(output.includes('/pages/0/match'), `rstack dev ${action} did not point at /pages/0/match.`)
          assert.ok(output.includes('A live development UI cannot share a root page that holds every path with pages of another sign-in kind.'),
            `rstack dev ${action} did not report the mixed prefix-root refusal.`)
          assert.ok(output.includes(remedy), `rstack dev ${action} did not name match: exact as the fix.`)
          return true
        })
      }

      // (ii) Exact root alongside /review/ starts with real Vite and real Session, loads TS modules
      // for both kinds, keeps routed and anonymous refusals, and hot-updates a shared module without reload.
      await replaceIn(sessionFile,
        '  - prefix: /\n    signIn: citizen_portal\n',
        '  - prefix: /\n    match: exact\n    signIn: citizen_portal\n')
      await replaceIn(sessionFile, '  - prefix: /review.html\n', '  - prefix: /review/\n')
      await replaceIn(planFile, '  page: /review.html\n', '  page: /review/index.html\n')

      const ui = join(liveProject, 'web')
      await rm(join(ui, 'public'), { recursive: true })
      await rm(join(ui, 'src'), { recursive: true })
      await mkdir(join(ui, 'src'), { recursive: true })
      await mkdir(join(ui, 'review'), { recursive: true })
      await writeFile(join(ui, 'vite.config.mjs'), `export default {
  base: '/',
  server: {
    host: '127.0.0.1',
    strictPort: true,
    hmr: {
      path: '__vite_hmr',
    },
  },
}
`)
      const sharedFile = join(ui, 'src', 'shared.ts')
      const sharedInitial = `export const label: string = 'initial-shared-value'

export function renderShared(role: string, target: HTMLElement): void {
  target.textContent = role + ':' + label
}

if (import.meta.hot) {
  import.meta.hot.accept((next) => {
    if (!next) return
    const target = document.getElementById('shared')
    const role = document.documentElement.dataset.role ?? ''
    if (target) next.renderShared(role, target)
    document.documentElement.dataset.hmrUpdates = String(
      Number(document.documentElement.dataset.hmrUpdates ?? '0') + 1,
    )
  })
}
`
      await writeFile(sharedFile, sharedInitial)
      await writeFile(join(ui, 'src', 'applicant.ts'), `import { renderShared } from './shared.ts'
document.documentElement.dataset.role = 'applicant'
document.documentElement.dataset.bootId = crypto.randomUUID()
const target = document.getElementById('shared')
if (target) renderShared('applicant', target)
document.documentElement.dataset.previewLoaded = 'true'
`)
      await writeFile(join(ui, 'src', 'reviewer.ts'), `import { renderShared } from './shared.ts'
document.documentElement.dataset.role = 'reviewer'
document.documentElement.dataset.bootId = crypto.randomUUID()
const target = document.getElementById('shared')
if (target) renderShared('reviewer', target)
document.documentElement.dataset.previewLoaded = 'true'
`)
      await writeFile(join(ui, 'index.html'), `<!doctype html>
<html lang="en">
  <head><title>Applicant live preview</title></head>
  <body>
    <div id="shared"></div>
    <script type="module" src="/src/applicant.ts"></script>
  </body>
</html>
`)
      await writeFile(join(ui, 'review', 'index.html'), `<!doctype html>
<html lang="en">
  <head><title>Reviewer live preview</title></head>
  <body>
    <div id="shared"></div>
    <script type="module" src="/src/reviewer.ts"></script>
  </body>
</html>
`)
      assert.equal((await dev('check', liveProject)).ok, true)

      keepScratch = true
      const report = await dev('start', liveProject, '--ttl', '5m')
      try {
        assert.equal(report.status, 'ready')
        const application = loopback(report.application)
        const signInUrls = new Map(report.externalSignIns.map(({ kind, signIn }) => [kind, new URL(signIn)]))
        assert.equal(signInUrls.get('citizen_portal')?.searchParams.get('return'), '/')
        assert.equal(signInUrls.get('esignet-reviewer')?.searchParams.get('return'), '/review/index.html')

        for (const unrouted of ['/@vite/client', '/src/shared.ts']) {
          const anon = await fetch(new URL(unrouted, application), { redirect: 'manual', signal: AbortSignal.timeout(5_000) })
          assert.equal(anon.status, 302, `Anonymous ${unrouted} must be refused.`)
          assert.equal(anon.headers.get('location'), '/session/sign-in?return=%2F')
          await anon.body?.cancel()
        }

        const author = await browser.newPage()
        const reviewer = await browser.newPage()
        try {
          const watchPage = page => {
            const state = { loads: 0, sockets: [], closedSockets: [], moduleUrls: [] }
            page.on('load', () => { state.loads += 1 })
            page.on('response', response => {
              const url = new URL(response.url())
              if (url.origin === application.origin && url.pathname.startsWith('/src/') && response.status() === 200) {
                state.moduleUrls.push(url.pathname)
              }
            })
            page.on('websocket', socket => {
              const url = new URL(socket.url())
              state.sockets.push(url.pathname)
              socket.on('close', () => state.closedSockets.push(url.pathname))
            })
            return state
          }
          const authorState = watchPage(author)
          const reviewerState = watchPage(reviewer)

          const signIn = async (page, actor, landing, start) => {
            await page.goto(start.href)
            await page.locator(`input[name="identity"][value="${actor}"]`).check()
            await Promise.all([
              page.waitForURL(landing.href),
              page.getByRole('button', { name: 'Sign in', exact: true }).click(),
            ])
          }

          await signIn(author, 'author', new URL('/', application), signInUrls.get('citizen_portal'))
          await author.locator('html[data-preview-loaded="true"]').waitFor({ state: 'attached' })
          await signIn(reviewer, 'reviewer', new URL('/review/index.html', application), signInUrls.get('esignet-reviewer'))
          await reviewer.locator('html[data-preview-loaded="true"]').waitFor({ state: 'attached' })

          assert.equal(await author.locator('#shared').textContent(), 'applicant:initial-shared-value')
          assert.equal(await reviewer.locator('#shared').textContent(), 'reviewer:initial-shared-value')
          assert.ok(authorState.moduleUrls.includes('/src/applicant.ts'), 'Applicant TS module did not load via application origin.')
          assert.ok(authorState.moduleUrls.includes('/src/shared.ts'), 'Shared TS module did not load for applicant.')
          assert.ok(reviewerState.moduleUrls.includes('/src/reviewer.ts'), 'Reviewer TS module did not load via application origin.')
          assert.ok(reviewerState.moduleUrls.includes('/src/shared.ts'), 'Shared TS module did not load for reviewer.')

          // Wait until both HMR sockets are open on /__vite_hmr.
          for (const [label, state] of [['applicant', authorState], ['reviewer', reviewerState]]) {
            const deadline = Date.now() + 10_000
            while (!state.sockets.includes('/__vite_hmr') && Date.now() < deadline) {
              await wait(100)
            }
            assert.ok(state.sockets.includes('/__vite_hmr'), `The ${label} HMR socket did not connect on /__vite_hmr.`)
            assert.ok(!state.closedSockets.includes('/__vite_hmr'), `The ${label} HMR socket closed unexpectedly.`)
          }

          // Cross-kind routed pages and root upgrade stay refused.
          const authorReview = await browserFetch(author)(new URL('/review/', application), { redirect: 'manual' })
          assert.equal(authorReview.status, 302)
          await authorReview.body?.cancel()
          const reviewerRoot = await browserFetch(reviewer)(new URL('/', application), { redirect: 'manual' })
          assert.equal(reviewerRoot.status, 302)
          await reviewerRoot.body?.cancel()
          const reviewerRootUpgrade = await reviewer.evaluate(() => new Promise(resolve => {
            const ws = new WebSocket(location.origin.replace('http:', 'ws:') + '/')
            ws.onopen = () => { ws.close(); resolve('opened') }
            ws.onerror = () => resolve('rejected')
            ws.onclose = () => resolve('rejected')
          }))
          assert.equal(reviewerRootUpgrade, 'rejected', 'Reviewer WebSocket upgrade to exact root / must be refused.')

          // Real hot update to the shared TS module must update both pages in place with zero page reloads.
          const authorBoot = await author.evaluate(() => document.documentElement.dataset.bootId)
          const reviewerBoot = await reviewer.evaluate(() => document.documentElement.dataset.bootId)
          const authorLoadsBefore = authorState.loads
          const reviewerLoadsBefore = reviewerState.loads

          await writeFile(sharedFile, sharedInitial.replace('initial-shared-value', 'hot-updated-shared-value'))
          await author.waitForFunction(
            () => document.getElementById('shared')?.textContent === 'applicant:hot-updated-shared-value',
            { timeout: 15_000 },
          )
          await reviewer.waitForFunction(
            () => document.getElementById('shared')?.textContent === 'reviewer:hot-updated-shared-value',
            { timeout: 15_000 },
          )

          assert.equal(await author.evaluate(() => document.documentElement.dataset.bootId), authorBoot,
            'Applicant page reloaded instead of applying HMR.')
          assert.equal(await reviewer.evaluate(() => document.documentElement.dataset.bootId), reviewerBoot,
            'Reviewer page reloaded instead of applying HMR.')
          assert.equal(authorState.loads, authorLoadsBefore, 'Applicant page fired a full reload during HMR.')
          assert.equal(reviewerState.loads, reviewerLoadsBefore, 'Reviewer page fired a full reload during HMR.')
          assert.ok(Number(await author.evaluate(() => document.documentElement.dataset.hmrUpdates ?? '0')) >= 1)
          assert.ok(Number(await reviewer.evaluate(() => document.documentElement.dataset.hmrUpdates ?? '0')) >= 1)

          // Product and function kind boundaries remain enforced in live mode.
          const reviewerTasks = await reviewer.evaluate(async () => {
            const answer = await fetch('/registry/casework/v1/review-tasks?queue=facility-addresses', {
              headers: { 'registry-client': 'page', accept: 'application/json' },
            })
            return { status: answer.status, body: await answer.json() }
          })
          assert.equal(reviewerTasks.status, 200)
          assert.ok(reviewerTasks.body.items.length > 0)
          const authorCasework = await author.evaluate(async () => {
            const answer = await fetch('/registry/casework/v1/review-tasks', {
              headers: { 'registry-client': 'page', accept: 'application/json' },
            })
            return { status: answer.status, body: await answer.json() }
          })
          assert.equal(authorCasework.status, 403)
          assert.equal(authorCasework.body.code, 'session.refused')
        } finally {
          await Promise.all([author.close(), reviewer.close()])
        }
      } finally {
        const stopped = await dev('stop', report.run_id, '--clean')
        assert.equal(stopped.cleaned, true)
        keepScratch = false
      }
      console.log('Mixed sign-in live Vite preview refused a prefix root, loaded TS modules for both kinds with match: exact, and applied a shared-module HMR update without full reload.')
    } finally {
      await rm(liveProject, { recursive: true, force: true })
    }
  }
  async function runProject(project, functionName, journey, onReady, drive = exercise) {
    const before = await treeDigest(project)
    // Keep recovery state if startup times out and the driver never sees a run ID.
    keepScratch = true
    const report = await dev('start', project, '--ttl', '5m')
    let url
    let privateOrigin
    let result
    try {
      await onReady?.(report)
      assert.equal(report.status, 'ready')
      assert.equal(report.database.mode, 'managed')
      const status = await dev('status', report.run_id)
      assert.equal(status.status, 'ready')
      const actor = { 'register-business': 'registrar', 'claim-business': 'business-claimant' }[functionName]
      const previewUrl = run => loopback((actor && run.previewActors?.[actor]) ?? run.preview ?? run.application)
      url = previewUrl(report)
      assert.equal(previewUrl(status).href, url.href)
      const marker = join(dirname(report.logs), 'application-preview-function-origin')
      if (functionName === null) {
        await assert.rejects(stat(marker), { code: 'ENOENT' })
      } else {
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
      }
      result = await drive(browser, url, journey, report, actor)
    } finally {
      const stopped = await dev('stop', report.run_id, '--clean')
      assert.equal(stopped.cleaned, true)
      const volumes = await command('docker', ['volume', 'ls', '-q', '--filter', `name=${report.database.volume}`])
      assert.ok(!volumes.split('\n').includes(report.database.volume), 'The managed volume survived clean stop.')
      const containers = await command('docker', ['ps', '-aq', '--filter', `label=org.registrystack.rstack.dev-run=${report.run_id}`])
      assert.equal(containers.trim(), '', 'The managed PostgreSQL container survived clean stop.')
      keepScratch = false
    }
    const actorOrigins = Object.values(report.previewActors ?? {}).map(loopback)
    for (const address of [url, ...(privateOrigin ? [privateOrigin] : []), ...actorOrigins]) {
      await assert.rejects(fetch(address, { signal: AbortSignal.timeout(2_000) }), { name: 'TypeError' })
    }
    assert.equal(await treeDigest(project), before, 'Preview modified the authored project.')
    return { result, volume: report.database.volume }
  }

  async function runEsignetRegistration() {
    assert.ok(!managed && env.RSTACK_SESSION_BIN, 'An eSignet source preview needs RSTACK_SESSION_BIN.')
    const project = await installProject('business-registration', 'esignet-business-registration')
    await stageEsignetPreview(project, replaceIn)
    keepScratch = true
    const session = join(project, 'session.yaml')
    const authoredSession = await readFile(session, 'utf8')
    const withoutFunctions = authoredSession.replace(/^functions:\n[\s\S]*?(?=^signIns:)/mu, '')
    assert.notEqual(withoutFunctions, authoredSession)
    await writeFile(session, withoutFunctions)
    try {
      for (const args of [['check'], ['start'], ['start', '--strict']]) {
        await assert.rejects(execute(rstack, devArgs(...args, project), { env, timeout: 30_000 }), error => {
          assert.ok(Number.isInteger(error.code) && error.code !== 0)
          assert.ok((error.stdout + error.stderr)
            .includes('Declare matching page functions in the Session file, or remove the page callers from service.yaml.'))
          return true
        })
      }
    } finally {
      await writeFile(session, authoredSession)
    }
    const result = await esignetPreview(browser, project, dev, async runtimeConfig => {
      await execute(env.RSTACK_SESSION_BIN,
        ['--posture', 'development', '--runtime-config', runtimeConfig, 'check', '--format', 'json'], { env })
      await assert.rejects(execute(env.RSTACK_SESSION_BIN,
        ['--posture', 'production', '--runtime-config', runtimeConfig, 'check', '--format', 'json'], { env }),
        error => Number.isInteger(error.code) && error.code !== 0 && /platform\.posture\./u.test(error.stdout + error.stderr))
    })
    const documentsProject = await installProject('business-registration', 'esignet-business-documents')
    await stageDocumentsEsignetPreview(documentsProject, replaceIn)
    keepScratch = true
    const documentsResult = await documentsEsignetPreview(browser, documentsProject, dev)
    keepScratch = false
    return { name: 'esignet-business-registration', ...result, ...documentsResult }
  }

  async function runExamples() {
    const medicalProject = await installProject('medical-renewal')
    const businessProject = await installProject('business-registration')
    const businessCopy = await installProject('business-registration', join('copies', 'elsewhere', 'business-registration'))
    const exported = await exportPreview({
      rstack, devArgs, env, project: businessProject, copy: businessCopy, medical: medicalProject, scratch,
    })
    const medical = await runProject(medicalProject, 'renew', renewal, !managed && !process.env.RSTACK_PREVIEW_EXAMPLES_DIR
      ? report => checkPreviewRuntimeSnapshot(dirname(report.logs)) : undefined)
    const claimProject = await installProject('business-registration', 'business-claim')
    await seedBusinessClaim(claimProject)
    const registered = await runProject(businessProject, 'register-business', business)
    const claimed = await runProject(claimProject, 'claim-business', claim, undefined, sessionClaim)
    // A managed candidate built before the delegate invitation example ships
    // without it; the source examples always carry it.
    const delegateShipped = await stat(join(examples, 'delegate-invitation')).then(() => true, error => {
      if (error.code !== 'ENOENT' || !managed) throw error
      return false
    })
    const delegateProject = delegateShipped ? await installProject('delegate-invitation') : undefined
    if (!managed && !process.env.RSTACK_PREVIEW_EXAMPLES_DIR) {
      assert.ok(delegateProject, 'Source preview smoke requires the delegate-invitation example.')
      const before = await treeDigest(delegateProject)
      const output = join(scratch, 'export-delegate-invitation')
      await exportBundle({
        rstack, devArgs, env, project: delegateProject, output,
        state: join(scratch, 'export-delegate-invitation-state'),
      })
      await command(process.execPath, [
        '--test', '--test-timeout=30000',
        join(delegateProject, 'functions', 'issue-invitation', 'issue.test.mjs'),
        join(delegateProject, 'functions', 'redeem-invitation', 'redeem.test.mjs'),
        join(delegateProject, 'functions', 'redeem-invitation', 'redeem-host.test.mjs'),
      ], {
        ...env,
        INVITATION_FUNCTION_BUNDLE: output,
        INVITATION_REFERENCE_HOST: join(scratch, 'reference-host', 'host.mjs'),
      })
      assert.equal(await treeDigest(delegateProject), before, 'Delegate invitation function tests modified the authored project.')
    }
    const delegated = delegateProject
      ? await runProject(delegateProject, 'redeem-invitation', null, undefined, delegateInvitation)
      : undefined
    let scopeFreeRead
    if (!managed) {
      const project = await installProject('business-registration', 'scope-free-business-read')
      await setupScopeFreeBusinessRead(project)
      const { result } = await runProject(project, 'claim-business', null, undefined, scopeFreeBusinessRead)
      scopeFreeRead = { name: 'scope-free-business-read', ...result }
    }
    assert.notEqual(medical.volume, registered.volume)
    // Every run proves permit-review, unless a managed candidate whose release
    // ships no Coordinator says so explicitly; a missing install then fails.
    const skipPermit = process.env.RSTACK_PREVIEW_SKIP_PERMIT_REVIEW === 'no-coordinator-in-release'
    assert.ok(!skipPermit || managed, 'Only a managed candidate may skip permit-review.')
    let permit
    if (!skipPermit) {
      const permitProject = await installProject('permit-review')
      // Exercise a routed product that the selected person cannot use. The
      // coordinator must decide with an empty-scope token from the run issuer.
      await replaceIn(join(permitProject, 'dev.yaml'), /\n    officer:\n/u,
        '\n    officer:\n      coordinator:\n        get: [/v1/workflows/permit-flow]\n')
      // Exercise the new authoring and binding only with the source build.
      // Managed candidate runs use the examples and capabilities they shipped.
      if (!managed) {
        const digest = join(permitProject, 'functions', 'digest-application', 'index.ts')
        await replaceIn(digest, 'async (request) => handleDigest(request)',
          'async (request, ctx) => ctx.caller.kind === "service" && ctx.caller.via === "coordinator"'
            + ' && !request.headers.has("authorization") ? handleDigest(request) : new Response(null, { status: 403 })')
        // A page function beside the two Coordinator functions, open to officers.
        await replaceIn(join(permitProject, 'service.yaml'), '\nroles:\n',
          '\n  whoami:\n    callers:\n      page:\n        roles: [officer]\nroles:\n')
        await mkdir(join(permitProject, 'functions', 'whoami'))
        await writeFile(join(permitProject, 'functions', 'whoami', 'index.ts'), [
          "import { defineFunction } from '../../generated/server.js'",
          '',
          "export default defineFunction('whoami', async (_request, ctx) => Response.json({ caller: ctx.caller }))",
          '',
        ].join('\n'))
        await replaceIn(join(permitProject, 'project', 'registry.yaml'),
          '    requiredScopes: ["registry:permit:read"]', '    requiredScopes: unrestricted')
        // The authorized scope-free requester deliberately uses the preview
        // OAuth client ID. Only the person with the product grant may use it.
        await replaceIn(join(permitProject, 'project', 'registry.yaml'),
          '    requesterClients: [permit-officer]', '    requesterClients: [rstack-preview]')
        await replaceIn(join(permitProject, 'project', 'registry.yaml'),
          /(^  permit-reader:\n[\s\S]*?          rowBoundaries:)\n            - field: office\n              claim: registry_office\n              operator: equals$/mu,
          '$1 unrestricted')
        await replaceIn(join(permitProject, 'dev.yaml'), '    client: permit-officer\n', '    client: rstack-preview\n')
        await replaceIn(join(permitProject, 'dev.yaml'), '  actors:\n',
          '  actors:\n    administrator:\n      breg:\n        get: [/v1/records/permit-applications]\n')
        await replaceIn(join(permitProject, 'service.yaml'), '\nroles:\n',
          '\n  check-permits:\n    asCaller: [permits]\n    callers:\n      page:\n        roles: [officer, administrator]\nroles:\n')
        await mkdir(join(permitProject, 'functions', 'check-permits'))
        await writeFile(join(permitProject, 'functions', 'check-permits', 'index.ts'), [
          "import { defineFunction } from '../../generated/server.js'",
          '',
          "export default defineFunction('check-permits', async (_request, ctx) => {",
          '  try {',
          "    const { items } = await ctx.asCaller.permits.list('permit-application', { accessProfile: 'permit-reader' })",
          '    return Response.json({ count: items.length })',
          '  } catch (error) {',
          '    const refused = error as { status?: number, problem?: { type?: string } }',
          '    return Response.json({ upstreamStatus: refused.status, upstreamType: refused.problem?.type })',
          '  }',
          '})',
          '',
        ].join('\n'))
      }
      let coordinatorKey
      permit = await runProject(permitProject, 'assess-permit', null, !managed ? async report => {
        const runRoot = dirname(report.logs)
        const runtimeName = (await readdir(runRoot)).find(name =>
          ['coordinator-runtime.yaml', 'project-permit-flow-runtime.yaml'].includes(name))
        assert.ok(runtimeName, 'The permit Coordinator has no generated runtime configuration.')
        const runtime = await readFile(join(runRoot, runtimeName), 'utf8')
        const signingKey = runtime.match(/signingKeyRef: ['"]?secret:file\/([a-z0-9-]+-function-client-key)['"]?/u)
        assert.ok(signingKey, 'The preview Coordinator has no run-scoped function signing key.')
        coordinatorKey = join(runRoot, signingKey[1])
        const key = await lstat(coordinatorKey)
        assert.ok(key.isFile())
        assert.equal(key.mode & 0o777, 0o600)
      } : undefined,
        (browser, url, _journey, report) => permitSession(browser, url, report, !managed, peers =>
          permitReview(browser, url, report, !managed, peers)))
      if (coordinatorKey) await assert.rejects(lstat(coordinatorKey), { code: 'ENOENT' })
      assert.equal(new Set([medical.volume, registered.volume, permit.volume]).size, 3)
    }

    const results = [
      { name: 'medical-renewal', ...medical.result, directAnonymousStatus: 401, wrongOriginStatus: 403 },
      { name: 'business-registration', ...registered.result, directAnonymousStatus: 401, wrongOriginStatus: 403 },
      { name: 'business-claim', ...claimed.result, directAnonymousStatus: 401, wrongOriginStatus: 403 },
      delegated
        ? { name: 'delegate-invitation', ...delegated.result, directAnonymousStatus: 401, wrongOriginStatus: 403 }
        : { name: 'delegate-invitation', skipped: 'This release ships no delegate invitation example.' },
      permit
        ? { name: 'permit-review', ...permit.result, directAnonymousStatus: 401, wrongOriginStatus: 403 }
        : { name: 'permit-review', skipped: 'This release ships no Coordinator.' },
      exported,
    ]
    return { results, businessProject, scopeFreeRead }
  }

  try {
    await mkdir(state, { mode: 0o700 })
    if (plan.includes('public-functions')) {
      const project = await installProject('medical-renewal', 'public-functions')
      const schedulingctl = env.RSTACK_SCHEDULINGCTL_BIN ?? join(dirname(rstack), 'schedulingctl')
      await stagePublicFunctionsPreview(project, path => command(schedulingctl, ['init', path, '--template', 'standalone-exact-time'], env))
      keepScratch = true
      assert.equal((await dev('check', project)).ok, true)
      const { result } = await runProject(project, 'search', null, undefined, publicFunctionsPreview)
      console.log(JSON.stringify(result))
      return
    }
    if (selector === '--esignet') {
      console.log(JSON.stringify(await runEsignetRegistration()))
      return
    }
    if (plan.includes('built-ui')) {
      keepScratch = true
      await builtUiPreview(await installProject('business-registration', 'built-ui-business'), scratch, browser, dev)
      keepScratch = false
    }
    if (plan.includes('dev-ui')) {
      keepScratch = true
      await devUiPreview(await installProject('business-registration', 'dev-ui-business'), browser, dev)
      keepScratch = false
    }
    if (plan.every(name => sourceGroups.ui.includes(name))) return

    const reviews = []
    for (const kind of plan.filter(name => name.startsWith('current-source'))) {
      const eSignet = kind === 'current-source-esignet'
      const pageService = kind === 'current-source-page-as-service'
      const name = eSignet ? 'current-source-esignet-review' : 'current-source-review'
      const review = await installProject('business-registration', selector === '--current-source-esignet'
        ? 'current-source-review' : name)
      await stageCurrentSourcePreview(review, { eSignet, pageAsService: pageService || eSignet })
      if (eSignet) {
        await mixedSignInLivePreview(review)
      } else {
        await checkCurrentSourceProfiles(review, async () =>
          JSON.parse((await execute(rstack, devArgs('check', review), { env })).stdout))
      }
      const drive = pageService ? currentSourcePageAsService : eSignet ? currentSourceEsignetReview : currentSourceReview
      const { result } = await runProject(review, 'review-context', null, undefined, drive)
      const { privateListener, ...proof } = result
      if (privateListener) {
        await assert.rejects(fetch(privateListener, { signal: AbortSignal.timeout(2_000) }), { name: 'TypeError' })
      }
      reviews.push({ name, ...proof })
    }
    let pageOnlyResult
    if (plan.includes('function-free')) {
      const pageOnly = await installProject('business-registration', 'function-free-business-registration')
      const service = join(pageOnly, 'service.yaml')
      const devPlan = join(pageOnly, 'dev.yaml')
      await rm(join(pageOnly, 'functions'), { recursive: true })
      await replaceIn(service, /^functions:\n(?: {2}.*\n)+/mu, '')
      await replaceIn(devPlan, /^    business-claimant:\n(?: {6}.*\n)+/mu, '')
      await replaceIn(devPlan, '          - "/v1/records/businesses/{recordId}"\n',
        '          - "/v1/records/businesses/{recordId}"\n        post: [/v1/actions/register-business]\n')
      await writeFile(join(pageOnly, 'web', 'src', 'page.ts'), 'document.title = "Function-free registration"\n')
      const exported = await exportPageOnlyPreview({ rstack, devArgs, env, project: pageOnly, scratch })
      const { result } = await runProject(pageOnly, null, null, undefined, functionFreeBusiness)
      pageOnlyResult = { name: 'function-free-business-registration', ...result, ...exported }
    }
    const { results, businessProject, scopeFreeRead } = plan.includes('examples')
      ? await runExamples()
      : { results: [] }
    if (pageOnlyResult) results.push(pageOnlyResult)
    if (scopeFreeRead) results.push(scopeFreeRead)
    results.push(...reviews)
    if (plan.includes('esignet')) results.push(await runEsignetRegistration())
    if (plan.includes('shared-sign-in')) results.push(await sharedSignInPreview(rstack, clientTarball, browser))
    if (plan.includes('rebuild')) {
      const entry = join(businessProject, 'functions', 'register-business', 'index.ts')
      // Keep the normal function binding and use distinctive data to prove the edit was built.
      await replaceIn(entry,
        "businesses.invoke('register-business', input,",
        "businesses.invoke('register-business', { ...input, legalName: 'Rebuilt Service Cooperative' },",
      )
      const declaration = "export default defineFunction('register-business', async (request, ctx) => {"
      const exception = 'Synthetic preview handler diagnostic.'
      await replaceIn(entry, declaration, [
        declaration,
        "  if (new URL(request.url).pathname.endsWith('/fixture-handler-throw')) {",
        `    throw new Error(${JSON.stringify(exception)})`,
        '  }',
      ].join('\n'))
      const restoreNativeSource = await editAfterBuild(businessProject)
      const editedRun = await runProject(businessProject, 'register-business',
        (page, url) => business(page, url, 'Rebuilt Service Cooperative'), restoreNativeSource,
        async (browser, url, journey, report) => {
          const result = await exercise(browser, url, journey, report, 'registrar')
          const thrown = await withPreviewFetch(browser, report, get =>
            actorCall(url, '/api/functions/register-business/fixture-handler-throw', {}, get), 'registrar')
          assert.equal(thrown.status, 500)
          assert.equal(thrown.body?.code, 'function.failed')
          assert.ok(thrown.body?.detail === exception, 'The preview did not return the handler diagnostic.')
          assert.ok(thrown.body?.stack?.includes(exception), 'The preview did not return the handler stack.')
          const log = await readFile(join(report.logs, 'application-runtime.log'), 'utf8')
          assert.ok(log.includes('The function failed: ' + exception), 'The preview did not log the handler diagnostic.')
          return { ...result, handlerThrow: true }
        })
      results.push({ name: 'business-registration', rebuiltSource: true, capturedNativeSource: true,
        ...editedRun.result, directAnonymousStatus: 401, wrongOriginStatus: 403 })
    }
    if (plan.includes('failed-start')) {
      const buildFailures = {
        'preview-build': {
          name: 'preview-build',
          edit: (entry, source) => writeFile(entry, source + '\nconst syntheticBuildRefusal: string = 1\n'),
          diagnostic: /Preview TypeScript check failed\.\r?\nfunctions\/register-business\/index\.ts:\d+:\d+ TS2322/u,
        },
        'preview-bundle': {
          name: 'preview-bundle',
          async edit(entry, source) {
            // A declaration satisfies TypeScript, but esbuild must find the runtime import.
            await writeFile(join(dirname(entry), 'fixture-types-only.d.ts'), 'export declare function buildProbe(): void\n')
            await writeFile(entry, "import { buildProbe } from './fixture-types-only.js'\nbuildProbe()\n" + source)
          },
          diagnostic: /Preview bundle failed\. Check the page and function imports\./u,
        },
      }
      for (const phase of ['preview-build', 'preview-bundle', 'post-breg', 'changed-native']) {
        const project = await installProject('business-registration', phase)
        const failureState = join(scratch, phase + '-state')
        await mkdir(failureState, { mode: 0o700 })
        const failureEnv = { ...env, RSTACK_DEV_STATE_DIR: failureState }
        keepScratch = true
        const probe = phase === 'changed-native' ? editBeforeCapture : failedStart
        results.push(await probe({
          project, state: failureState, env: failureEnv, afterBreg: phase === 'post-breg',
          buildFailure: buildFailures[phase],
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

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    console.error(error.message)
    process.exitCode = 1
  })
}
