import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { createHash, randomUUID, X509Certificate } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { isAbsolute, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { BrowserAuthorizationError, BrowserAuthorizationEvidence, browserStages, logoutCheckpoints, readBrowserAuthorizationRecords, requestFrameForDiagnostics, withIssuerLogoutCallback } from './browser-authorization.mjs'
import { browserEvidenceFilename, browserEvidenceHeader, maxBrowserEvidenceRows } from './browser-edge.mjs'
import { checkReviewResult, reviewAfterReload, reviewStep } from './browser-review.mjs'
import { registerBusiness } from './browser-registration.mjs'
import { assertReceipt } from './receipt.mjs'

const [playwright, config, passwords, bundle, profile = 'breg', ...compose] = process.argv.slice(2)
if (![playwright, config, passwords, bundle].every(path => path && isAbsolute(path))) {
  throw new Error('Pass absolute paths to the Playwright module, reference inputs, test passwords, and frozen bundle.')
}

const origin = 'https://127.0.0.1:8443'
const issuer = 'https://identity.reference.test:9443'
const cookieName = '__Host-registry-session'
const accessProfile = 'business-registrar'
const registrars = [
  { username: 'reference-registrar', password: 'REGISTRAR_PASSWORD' },
  { username: 'reference-registrar-two', password: 'SECOND_REGISTRAR_PASSWORD' },
]
const authorizationEvidence = new BrowserAuthorizationEvidence(maxBrowserEvidenceRows)

async function signIn(person, path = '/apply/', expectedSignIn = 'registrar') {
  const context = await browser.newContext()
  const authorizations = new Map()
  const starts = []
  context.on('request', request => {
    const url = new URL(request.url())
    const scope = url.origin === origin ? 'app' : url.origin === issuer ? 'issuer' : undefined
    const method = request.method()
    authorizationEvidence.observe(request, scope, stage, url.pathname, method)
    if (url.origin === origin && url.pathname === '/session/sign-in') starts.push(request)
    if (method === 'GET' && url.origin === issuer && url.pathname === '/oauth2/authorize'
      && url.searchParams.get('redirect_uri') === origin + '/session/callback') {
      // The issuer can revisit the authorize URL within the same OIDC state.
      const state = url.searchParams.get('state')
      if (state) authorizations.set(state, url.searchParams.getAll('resource'))
    }
  })
  context.on('response', response => {
    const id = response.fromServiceWorker() ? undefined : response.headers()[browserEvidenceHeader]
    authorizationEvidence.observeResponse(response.request(), id)
  })
  context.on('requestfinished', request => authorizationEvidence.observeRequestEnd(request, true))
  context.on('requestfailed', request => authorizationEvidence.observeRequestEnd(request, false))
  const page = await context.newPage()
  page.setDefaultTimeout(15_000)
  await page.goto(origin + path)
  await page.waitForURL(url => url.origin === issuer)
  await page.getByRole('textbox', { name: /username/i }).fill(person.username)
  await page.locator('input[type=password]').fill((await readFile(join(passwords, person.password), 'utf8')).trim())
  await page.getByRole('button', { name: /sign in/i }).click()
  await page.waitForURL(origin + path)
  const { signIn, claims } = await sessionIdentity(page)
  assert.equal(signIn, expectedSignIn)
  assert.ok(typeof claims?.sub === 'string' && claims.sub.length > 0)
  assert.equal(claims.sub, identity.users[person.username].sub)
  return { context, page, subject: claims.sub, authorizations, starts }
}

async function sessionIdentity(page) {
  return page.evaluate(async () => {
    const response = await fetch('/session/me')
    return response.ok ? response.json() : {}
  })
}

async function checkAssets(page) {
  const manifest = JSON.parse(await readFile(join(bundle, 'manifest.json'), 'utf8'))
  const assets = {}
  for (const [file, suffix] of [['index.html', ''], ['app.js', 'app.js'], ['service.css', 'service.css']]) {
    const expected = createHash('sha256').update(await readFile(join(bundle, manifest.staticOutput, file))).digest('hex')
    const actual = await page.evaluate(async path => {
      const response = await fetch(path)
      const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', await response.arrayBuffer()))
      return { status: response.status, digest: Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('') }
    }, '/apply/' + suffix)
    assert.equal(actual.status, 200)
    assert.equal(actual.digest, expected)
    assets[file] = actual.digest
  }
  return assets
}

async function register(page, name) {
  const legalName = 'Synthetic business for ' + name
  const registrationNumber = 'LOGOUT-' + randomUUID().slice(0, 8)
  const { recordId } = await registerBusiness(page, origin, { legalName, registrationNumber })
  return { recordId, legalName, registrationNumber, registeringOffice: 'central' }
}

function recordPath(recordId) {
  return '/registry/businesses/v1/records/businesses/' + encodeURIComponent(recordId)
}

async function readRecord(page, recordId) {
  return page.evaluate(async ({ path, profile }) => {
    const response = await fetch(path, {
      cache: 'no-store',
      headers: { 'Registry-Client': 'page', 'Registry-Access-Profile': profile },
    })
    return { status: response.status, body: await response.json() }
  }, { path: recordPath(recordId), profile: accessProfile })
}

async function navigateToRecord(page, recordId) {
  // The signed-out document's CSP forbids fetch. Navigate with the same page binding instead.
  await page.setExtraHTTPHeaders({
    'Registry-Client': 'page',
    'Registry-Access-Profile': accessProfile,
    'Cache-Control': 'no-cache',
  })
  try {
    return await page.goto(origin + recordPath(recordId))
  } finally {
    await page.setExtraHTTPHeaders({})
  }
}

async function assertOwnRecord(page, expected) {
  const { status, body } = await readRecord(page, expected.recordId)
  assert.equal(status, 200)
  const { recordId, domainData } = body.data
  const { legalName, registrationNumber, registeringOffice } = domainData
  assert.deepEqual({ recordId, legalName, registrationNumber, registeringOffice }, expected)
  return status
}

async function signOut(page) {
  startStage(browserStages.signOut)
  // The frozen page is unchanged. Submit a top-level form as a service's own page would.
  await page.evaluate(() => {
    const form = document.createElement('form')
    form.method = 'post'
    form.action = '/session/sign-out'
    const button = document.createElement('button')
    button.textContent = 'Sign out for acceptance test'
    form.append(button)
    document.body.append(form)
  })
  const callbackUrl = issuer + '/oauth2/logout/callback'
  const signedOutUrl = origin + '/session/signed-out'
  const mainFrame = page.mainFrame()
  // Capture what the Playwright observer had seen when the real logout progressed.
  const onRequest = request => {
    if (request.method() === 'POST' && request.url() === callbackUrl
      && requestFrameForDiagnostics(request) === mainFrame) {
      authorizationEvidence.observeLogoutCheckpoint(mainFrame, logoutCheckpoints.callbackRequest)
    }
    if (request.method() === 'GET' && request.url() === signedOutUrl
      && request.isNavigationRequest() && requestFrameForDiagnostics(request) === mainFrame) {
      authorizationEvidence.observeLogoutCheckpoint(mainFrame, logoutCheckpoints.signedOutRequest)
    }
  }
  const onFrameNavigated = frame => {
    if (frame === mainFrame && frame.url() === signedOutUrl) {
      authorizationEvidence.observeLogoutCheckpoint(mainFrame, logoutCheckpoints.signedOutCommit)
    }
  }
  page.on('request', onRequest)
  page.on('framenavigated', onFrameNavigated)
  try {
    await withIssuerLogoutCallback(page, callbackUrl, authorizationEvidence, async () => {
      const [response] = await Promise.all([
        page.waitForResponse(item =>
          item.url() === origin + '/session/sign-out' && item.request().method() === 'POST'),
        page.getByRole('button', { name: 'Sign out for acceptance test' }).click(),
      ])
      assert.equal(response.status(), 303)
      startStage(browserStages.returnFromIssuer)
      await page.waitForURL(signedOutUrl)
    })
  } finally {
    page.off('request', onRequest)
    page.off('framenavigated', onFrameNavigated)
  }
}

let stage
function startStage(name) {
  stage = name
  console.error('Reference browser phase: ' + stage)
}

function reportFailure(error) {
  const kind = ['AssertionError', 'TimeoutError'].includes(error?.name) ? error.name : 'Error'
  console.error('Reference browser test stopped at ' + stage + ' (' + kind + ').')
  if (error instanceof BrowserAuthorizationError) console.error(error.message)
  process.exitCode = 1
}

let identity
let browser
let report
try {
  startStage('read browser inputs and load Playwright')
  identity = JSON.parse(await readFile(join(config, 'thunderid', 'identity-receipt.json'), 'utf8'))
  const pins = await Promise.all(['app', 'issuer'].map(async name => {
    const certificate = new X509Certificate(await readFile(join(config, name + '-tls', name + '.crt')))
    return createHash('sha256').update(certificate.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
  }))
  const { chromium } = await import(pathToFileURL(playwright))
  startStage('launch Chromium')
  browser = await chromium.launch({
    executablePath: process.env.REFERENCE_TEST_CHROMIUM,
    args: [
      '--host-resolver-rules=MAP identity.reference.test 127.0.0.1',
      '--no-proxy-server',
      '--ignore-certificate-errors-spki-list=' + pins.join(','),
    ],
  })
  if (profile === 'casework') {
    report = await checkCasework()
  } else {
    report = await checkBaseline()
  }
  startStage(browserStages.collectMarkers)
  // Bound the wait before closing Chromium. Keep collecting markers through its shutdown.
  await authorizationEvidence.waitForResponses()
} catch (error) {
  reportFailure(error)
} finally {
  if (browser) {
    startStage(browserStages.closeChromium)
    try {
      await browser.close()
      startStage('Chromium closed')
    } catch (error) {
      reportFailure(error)
    }
  }
}
if (report && !process.exitCode) {
  try {
    startStage('check browser authorization headers')
    const records = await readBrowserAuthorizationRecords(join(config, browserEvidenceFilename), maxBrowserEvidenceRows)
    report.browserAuthorization = authorizationEvidence.receipt(records)
    report.noBrowserAuthorizationHeader = true
    startStage('validate browser report')
    assertReceipt(profile, report)
    console.log(JSON.stringify(report, null, 2))
  } catch (error) {
    reportFailure(error)
  }
}

async function checkBaseline() {
  startStage(browserStages.firstSignIn)
  const first = await signIn(registrars[0])
  startStage(browserStages.secondSignIn)
  const second = await signIn(registrars[1])
  assert.notEqual(first.subject, second.subject)
  startStage(browserStages.verifyAssets)
  const assetSha256 = await checkAssets(first.page)
  startStage(browserStages.registerBusinesses)
  const firstRecord = await register(first.page, registrars[0].username)
  const secondRecord = await register(second.page, registrars[1].username)
  assert.notEqual(firstRecord.recordId, secondRecord.recordId)

  startStage(browserStages.verifyReadbacks)
  await assertOwnRecord(first.page, firstRecord)
  await assertOwnRecord(second.page, secondRecord)

  startStage(browserStages.checkCookie)
  const cookie = (await first.context.cookies(origin)).find(item => item.name === cookieName)
  assert.ok(cookie?.secure && cookie.httpOnly)
  await signOut(first.page)
  startStage(browserStages.refuseWithoutCookie)
  assert.ok(!(await first.context.cookies(origin)).some(item => item.name === cookieName))
  assert.equal((await navigateToRecord(first.page, firstRecord.recordId)).status(), 401)
  startStage(browserStages.refuseStaleCookie)
  await first.context.addCookies([cookie])
  const stale = await navigateToRecord(first.page, firstRecord.recordId)
  const sentCookie = await stale.request().headerValue('cookie')
  assert.ok(sentCookie?.split(';').some(item => item.trim() === cookie.name + '=' + cookie.value))
  assert.equal(stale.status(), 401)
  assert.equal(await stale.headerValue('registry-session-answer'), '1')
  assert.equal((await stale.json()).code, 'session.expired')
  startStage(browserStages.requireSignIn)
  await first.page.goto(origin + '/apply/')
  await first.page.waitForURL(url => url.origin === issuer)
  await first.page.getByRole('textbox', { name: /username/i }).waitFor()

  startStage(browserStages.verifySecondSession)
  assert.equal((await sessionIdentity(second.page)).claims?.sub, second.subject)
  await assertOwnRecord(second.page, secondRecord)
  return {
    distinctSubjects: true, separateContexts: true, assetSha256, formSubmissions: [200, 200],
    owningRecordReads: [200, 200],
    first: { signOut: 303, recordAfterSignOut: 401, staleCookieSent: true, staleCookie: 401, signInRequired: true },
    second: { sameSubjectAfterFirstSignOut: true, owningRead: 200 },
  }
}

async function caseworkJson(page, path, options = {}) {
  return page.evaluate(async ({ path, options }) => {
    const response = await fetch('/casework/v1/' + path, {
      ...options,
      cache: 'no-store',
      headers: { 'Registry-Client': 'page', ...options.headers },
    })
    return { status: response.status, body: response.status === 204 ? null : await response.json() }
  }, { path, options })
}

async function checkCasework() {
  const { parse } = await import(pathToFileURL(process.env.REFERENCE_YAML_MODULE))
  const journey = new URL('../../../../products/casework/examples/standalone-decision/dev-journeys.yaml', import.meta.url)
  const { steps } = parse(await readFile(journey, 'utf8')).journeys.find(item => item.id === 'confirm-a-decision')
  const submission = steps.find(step => step.id === 'request-a-decision').body
  const { decision } = steps.find(step => step.id === 'confirm').body

  startStage(browserStages.staffQueue)
  const admin = await signIn({
    username: 'reference-review-admin', password: 'ADMIN_REVIEW_PASSWORD',
  }, '/admin/', 'casework-admin')
  const reviewerSubject = identity.users[registrars[0].username].sub
  const bootstrap = {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'If-Match': '"0"', 'Idempotency-Key': 'staff-the-queue' },
    body: JSON.stringify({ teamId: 'decisions-team', staff: [{ issuer, subject: reviewerSubject }],
      supervisors: [], queueId: 'decisions' }),
  }
  const directory = await caseworkJson(admin.page, 'directory/bootstrap?accessProfile=administrator', bootstrap)
  assert.equal(directory.status, 200)
  assert.equal(directory.body.revision, 1)
  const team = directory.body.teams.find(item => item.id === 'decisions-team')
  assert.deepEqual(team?.servedQueues, ['decisions'])
  assert.deepEqual(team.members.map(({ issuer, subject }) => ({ issuer, subject })), [{ issuer, subject: reviewerSubject }])

  startStage(browserStages.seedReview)
  const args = [...compose, 'run', '-T', '--rm', '--no-deps', '--pull', 'never', 'casework-seed']
  const { stdout } = await promisify(execFile)('docker', args, { timeout: 60_000 })
  const accepted = JSON.parse(stdout)
  const { requestId } = accepted
  assert.match(requestId, /^[0-9a-f-]{36}$/iu)

  startStage(browserStages.reviewerRead)
  const reviewer = await signIn(registrars[0])
  const { page } = reviewer
  const firstCookie = (await reviewer.context.cookies(origin)).find(cookie => cookie.name === cookieName)
  assert.ok(firstCookie?.secure && firstCookie.httpOnly)
  const audiences = [...reviewer.authorizations.values()]
  assert.deepEqual(audiences, [['urn:example:business-register'], ['urn:example:standalone-decision']])
  await checkAssets(page)
  const record = await register(page, registrars[0].username)
  const businessRead = await assertOwnRecord(page, record)
  const businessSubject = (await sessionIdentity(page)).claims?.sub

  const taskListPath = 'review-tasks?queue=decisions&accessProfile=staff'
  const list = await caseworkJson(page, taskListPath)
  assert.equal(list.status, 200)
  assert.equal(list.body.status, 'complete')
  assert.equal(list.body.items.length, 1)
  const [task] = list.body.items
  assert.match(task.taskId, /^[0-9a-f-]{36}$/iu)
  assert.equal(task.requestId, requestId)
  assert.deepEqual(task.subject, submission.subject)
  assert.equal(task.queue, 'decisions')
  assert.deepEqual(task.eligibleProfiles, ['staff'])
  const taskPath = 'review-tasks/' + encodeURIComponent(task.taskId) + '?accessProfile=staff'
  const read = await caseworkJson(page, taskPath)
  assert.equal(read.status, 200)
  assert.equal(read.body.taskId, task.taskId)
  assert.equal(read.body.requestId, requestId)
  assert.equal(read.body.revision, task.revision)
  assert.equal(read.body.queue, task.queue)
  assert.equal(businessSubject, reviewerSubject)
  startStage(browserStages.reviewerDecision)
  const send = (path, options) => caseworkJson(page, path, options)
  const review = await reviewAfterReload({ page, origin, sessionIdentity }, send, {
    task: read.body, submission, decision, reviewer: { issuer, subject: reviewerSubject }, accepted,
  })
  const caseworkSubject = (await reviewStep('final reviewer read', sessionIdentity(page))).claims?.sub
  const cookies = await reviewStep('session cookie check', reviewer.context.cookies(origin))
  const lastCookie = cookies.find(cookie => cookie.name === cookieName)
  assert.ok(lastCookie?.value === firstCookie.value)
  assert.equal(reviewer.authorizations.size, 2)

  startStage(browserStages.producerRead)
  const returned = await promisify(execFile)('docker', [...args, 'read-result', requestId], { timeout: 60_000 })
  const { status: producerRead, result } = JSON.parse(returned.stdout)
  assert.equal(producerRead, 200)
  checkReviewResult(accepted, result, decision)

  startStage(browserStages.refuseReviewer)
  const adminRefusal = await caseworkJson(page, 'directory/bootstrap?accessProfile=administrator', bootstrap)
  startStage(browserStages.refuseCitizen)
  const citizen = await signIn(registrars[1])
  assert.notEqual(citizen.subject, reviewer.subject)
  const citizenRefusal = await caseworkJson(citizen.page, taskPath)
  return {
    reviewerSignIns: reviewer.starts.length,
    authorizedAudiences: audiences.flat(),
    sameReviewerSubject: businessSubject === reviewerSubject && caseworkSubject === reviewerSubject,
    businessRead,
    caseworkRead: read.status,
    producerRead,
    review,
    reviewerAdminRefusal: { status: adminRefusal.status, code: adminRefusal.body.code },
    citizenCaseworkRefusal: { status: citizenRefusal.status, code: citizenRefusal.body.code },
  }
}
