import assert from 'node:assert/strict'
import { createHash, randomUUID, X509Certificate } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { isAbsolute, join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [playwright, config, passwords, bundle] = process.argv.slice(2)
if (![playwright, config, passwords, bundle].every(path => path && isAbsolute(path))) {
  throw new Error('Pass absolute paths to the Playwright module, reference inputs, test passwords, and frozen bundle.')
}

const origin = 'https://127.0.0.1:8443'
const issuer = 'https://identity.reference.test:9443'
const apply = origin + '/apply/'
const cookieName = '__Host-registry-session'
const accessProfile = 'business-registrar'
const registrars = [
  { username: 'reference-registrar', password: 'REGISTRAR_PASSWORD' },
  { username: 'reference-registrar-two', password: 'SECOND_REGISTRAR_PASSWORD' },
]
const identity = JSON.parse(await readFile(join(config, 'thunderid', 'identity-receipt.json'), 'utf8'))
const pins = await Promise.all(['app', 'issuer'].map(async name => {
  const certificate = new X509Certificate(await readFile(join(config, name + '-tls', name + '.crt')))
  return createHash('sha256').update(certificate.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
}))
const { chromium } = await import(pathToFileURL(playwright))
const browser = await chromium.launch({
  executablePath: process.env.REFERENCE_TEST_CHROMIUM,
  args: [
    '--host-resolver-rules=MAP identity.reference.test 127.0.0.1',
    '--no-proxy-server',
    '--ignore-certificate-errors-spki-list=' + pins.join(','),
  ],
})
const authorizationHeaders = []

async function startRegistrar(person) {
  const context = await browser.newContext()
  const page = await context.newPage()
  page.setDefaultTimeout(15_000)
  page.on('request', request => {
    if (new URL(request.url()).origin === origin) authorizationHeaders.push(request.headerValue('authorization'))
  })
  await page.goto(apply)
  await page.waitForURL(url => url.origin === issuer)
  await page.getByRole('textbox', { name: /username/i }).fill(person.username)
  await page.locator('input[type=password]').fill((await readFile(join(passwords, person.password), 'utf8')).trim())
  await page.getByRole('button', { name: /sign in/i }).click()
  await page.waitForURL(apply)
  const { signIn, claims } = await sessionIdentity(page)
  assert.equal(signIn, 'registrar')
  assert.ok(typeof claims?.sub === 'string' && claims.sub.length > 0)
  assert.equal(claims.sub, identity.users[person.username].sub)
  return { context, page, subject: claims.sub }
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
  await page.locator('#legal-name').fill(legalName)
  await page.locator('#registration-number').fill(registrationNumber)
  const response = page.waitForResponse(item =>
    item.url() === origin + '/api/functions/register-business' && item.request().method() === 'POST')
  await page.getByRole('button', { name: 'Register business', exact: true }).click()
  const submitted = await response
  assert.equal(submitted.status(), 200)
  const { recordId } = await submitted.json()
  assert.match(recordId, /^[0-9a-f-]{36}$/i)
  await page.getByRole('heading', { name: 'Business registered' }).waitFor()
  assert.equal(await page.locator('#record-id').textContent(), recordId)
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
}

async function signOut(page) {
  stage = 'submit the first registrar sign-out form'
  const response = page.waitForResponse(item =>
    item.url() === origin + '/session/sign-out' && item.request().method() === 'POST')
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
  await page.getByRole('button', { name: 'Sign out for acceptance test' }).click()
  assert.equal((await response).status(), 303)
  stage = 'return from the issuer to the signed-out page'
  await page.waitForURL(origin + '/session/signed-out')
}

let stage = 'sign in two registrars'
let report
try {
  const first = await startRegistrar(registrars[0])
  const second = await startRegistrar(registrars[1])
  assert.notEqual(first.subject, second.subject)
  stage = 'verify assets and register both businesses'
  const assetSha256 = await checkAssets(first.page)
  const firstRecord = await register(first.page, registrars[0].username)
  const secondRecord = await register(second.page, registrars[1].username)
  assert.notEqual(firstRecord.recordId, secondRecord.recordId)

  stage = 'verify both exact BReg readbacks'
  await assertOwnRecord(first.page, firstRecord)
  await assertOwnRecord(second.page, secondRecord)

  stage = 'sign out the first registrar and refuse its old session'
  const cookie = (await first.context.cookies(origin)).find(item => item.name === cookieName)
  assert.ok(cookie?.secure && cookie.httpOnly)
  await signOut(first.page)
  stage = 'refuse the first registrar without a session cookie'
  assert.ok(!(await first.context.cookies(origin)).some(item => item.name === cookieName))
  assert.equal((await navigateToRecord(first.page, firstRecord.recordId)).status(), 401)
  stage = 'refuse the first registrar with the stale cookie'
  await first.context.addCookies([cookie])
  const stale = await navigateToRecord(first.page, firstRecord.recordId)
  const sentCookie = await stale.request().headerValue('cookie')
  assert.ok(sentCookie?.split(';').some(item => item.trim() === cookie.name + '=' + cookie.value))
  assert.equal(stale.status(), 401)
  assert.equal(await stale.headerValue('registry-session-answer'), '1')
  assert.equal((await stale.json()).code, 'session.expired')
  stage = 'require a new issuer sign-in for the protected page'
  await first.page.goto(apply)
  await first.page.waitForURL(url => url.origin === issuer)
  await first.page.getByRole('textbox', { name: /username/i }).waitFor()

  stage = 'verify that the second registrar is still signed in'
  assert.equal((await sessionIdentity(second.page)).claims?.sub, second.subject)
  await assertOwnRecord(second.page, secondRecord)
  assert.ok((await Promise.all(authorizationHeaders)).every(value => value === null))
  report = {
    distinctSubjects: true, separateContexts: true, assetSha256, formSubmissions: [200, 200],
    owningRecordReads: [200, 200],
    first: { signOut: 303, recordAfterSignOut: 401, staleCookieSent: true, staleCookie: 401, signInRequired: true },
    second: { sameSubjectAfterFirstSignOut: true, owningRead: 200 },
    noBrowserAuthorizationHeader: true,
  }
} catch (error) {
  console.error('Reference browser test stopped at ' + stage + ' (' + error.name + ').')
  process.exitCode = 1
} finally {
  await browser.close()
}
if (report) console.log(JSON.stringify(report, null, 2))
