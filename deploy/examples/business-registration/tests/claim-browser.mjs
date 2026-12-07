import assert from 'node:assert/strict'
import { createHash, randomBytes, randomUUID, X509Certificate } from 'node:crypto'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { claimantIssuer, claimServiceProfile } from './claim-config.mjs'
import { registerBusiness } from './browser-registration.mjs'

const [playwright, config, proofTarget] = process.argv.slice(2)
const origin = 'https://127.0.0.1:8443'
const issuer = 'https://identity.reference.test:9443'
const product = '/registry/businesses/v1'
const claimRoute = '/api/functions/claim-business'
const profile = { claimant: 'business-claimant', steward: 'business-claim-steward' }
const fixedRefusal = '{"message":"The business could not be claimed."}'

const pins = await Promise.all(['app-tls/app.crt', 'issuer-tls/issuer.crt', 'claimant/provider.crt'].map(async path => {
  const certificate = new X509Certificate(await readFile(join(config, path)))
  return createHash('sha256').update(certificate.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
}))
const { chromium } = await import(pathToFileURL(playwright))
const browser = await chromium.launch({
  executablePath: process.env.REFERENCE_TEST_CHROMIUM,
  args: [
    '--host-resolver-rules=MAP identity.reference.test 127.0.0.1, MAP claimant.reference.test 127.0.0.1',
    '--no-proxy-server', '--ignore-certificate-errors-spki-list=' + pins.join(','),
  ],
})

async function request(page, path, body, accessProfile) {
  return page.evaluate(async ({ path, body, accessProfile }) => {
    const started = performance.now()
    const headers = { 'Registry-Client': 'page' }
    if (accessProfile) headers['Registry-Access-Profile'] = accessProfile
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json'
      headers['Idempotency-Key'] = crypto.randomUUID()
    }
    const response = await fetch(path, {
      method: body === undefined ? 'GET' : 'POST',
      cache: 'no-store', redirect: 'manual', headers, body: JSON.stringify(body),
    })
    return { status: response.status, text: await response.text(), elapsed: performance.now() - started }
  }, { path, body, accessProfile })
}

async function nativeSignIn(path, username, passwordFile, kind) {
  const page = await browser.newPage()
  await page.goto(origin + path)
  await page.waitForURL(url => url.origin === issuer)
  await page.getByRole('textbox', { name: /username/i }).fill(username)
  await page.locator('input[type=password]').fill((await readFile(join(config, 'browser-passwords', passwordFile), 'utf8')).trim())
  await page.getByRole('button', { name: /sign in/i }).click()
  await page.waitForURL(origin + path)
  assert.equal(await signedInKind(page), kind)
  return page
}

async function signedInKind(page) {
  const me = await request(page, '/session/me')
  assert.equal(me.status, 200)
  return JSON.parse(me.text).signIn
}

async function claimSignIn(person) {
  const page = await browser.newPage()
  await page.goto(origin + '/claim/')
  await page.waitForURL(url => url.origin === claimantIssuer)
  const [callback] = await Promise.all([
    page.waitForResponse(response => {
      const url = new URL(response.url())
      return url.origin === origin && url.pathname === '/session/callback'
    }),
    page.getByRole('button', { name: 'Claimant ' + person }).click(),
  ])
  assert.equal(callback.status(), 200, 'external callback must finish the exchange')
  await page.waitForURL(origin + '/claim/')
  assert.equal(await signedInKind(page), profile.claimant)
  return page
}

const read = (page, id) => request(page, product + '/records/businesses/' + id, undefined, profile.claimant)
const proof = () => Array.from(randomBytes(10), byte => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[byte & 31]).join('')
const claim = (page, registrationNumber, code) => request(page, claimRoute, { registrationNumber, proof: code, subject: 'forged' })
const refusal = result => {
  assert.equal(result.status, 422)
  assert.ok(result.text === fixedRefusal, 'claim refusal bytes differ from the uniform response')
  assert.ok(result.elapsed >= 500, 'refusal must wait at least 500 ms')
}
const denied = result => assert.ok([401, 403, 404].includes(result.status), 'expected a refusal, got HTTP ' + result.status)

async function issue(steward, businessId, code) {
  const route = product + '/actions/issue-business-claim-proof'
  const conditions = await request(steward, route + '/target-conditions', { input: { businessId } }, profile.steward)
  assert.equal(conditions.status, 200)
  const result = await request(steward, route, {
    input: { businessId, proof: code }, preconditions: JSON.parse(conditions.text).preconditions,
  }, profile.steward)
  assert.equal(result.status, 200)
}

let phase = 'anonymous function refusal'
try {
  const signedOut = await browser.newPage()
  const response = await signedOut.request.post(origin + claimRoute, {
    maxRedirects: 0, ignoreHTTPSErrors: true,
    headers: { Origin: origin, 'Registry-Client': 'page', 'Idempotency-Key': randomUUID() },
    data: { registrationNumber: 'UNKNOWN', proof: proof() },
  })
  denied({ status: response.status() })
  phase = 'registrar sign-in'
  const registrar = await nativeSignIn('/apply/', 'reference-registrar', 'REGISTRAR_PASSWORD', 'registrar')
  phase = 'steward sign-in'
  const steward = await nativeSignIn('/steward-fixture/', 'reference-steward', 'STEWARD_PASSWORD', profile.steward)
  const register = async () => {
    await registrar.goto(origin + '/apply/')
    const registrationNumber = 'CLAIM-' + randomUUID().slice(0, 23)
    const { recordId } = await registerBusiness(registrar, origin, { legalName: 'Synthetic claim business', registrationNumber })
    return { registrationNumber, recordId }
  }
  phase = 'registration and unrelated-kind refusals'
  const business = await register()
  const other = await register()
  denied(await claim(registrar, business.registrationNumber, proof()))
  phase = 'external claimant callback and exchange'
  const one = await claimSignIn('one')
  const two = await claimSignIn('two')
  const code = proof()
  const otherCode = proof()
  phase = 'proof issuance'
  await issue(steward, business.recordId, code)
  await issue(steward, other.recordId, otherCode)
  phase = 'read and mutation refusals before linking'
  denied(await read(one, business.recordId))
  denied(await request(one, '/api/functions/register-business', {}))
  denied(await request(one, product + '/records/businesses:lookup', {
    selector: 'registration-number', values: { registrationNumber: business.registrationNumber },
  }, profile.claimant))
  denied(await request(one, product + '/actions/claim-business', {
    input: { businessId: business.recordId, proof: code, principal: 'forged' },
  }, profile.claimant))
  phase = 'person selecting the claim service profile'
  const selectedClaimProfile = await request(one,
    product + '/records/businesses:lookup?accessProfile=' + claimServiceProfile, {
      selector: 'registration-number', values: { registrationNumber: business.registrationNumber },
    })
  assert.equal(selectedClaimProfile.status, 403)
  assert.ok(JSON.parse(selectedClaimProfile.text).code === 'profile.not-authorized')
  phase = 'uniform claim refusal and linked read'
  refusal(await claim(two, 'UNKNOWN', code))
  refusal(await claim(two, business.registrationNumber, proof()))
  refusal(await claim(two, other.registrationNumber, code))
  const applied = await claim(one, business.registrationNumber, code)
  assert.equal(applied.status, 200)
  assert.ok(applied.text === JSON.stringify({ recordId: business.recordId }), 'claim success must contain only the Record ID')
  const record = await read(one, business.recordId)
  assert.equal(record.status, 200)
  assert.deepEqual(Object.keys(JSON.parse(record.text).data.domainData).sort(),
    ['legalName', 'registeringOffice', 'registrationNumber', 'status'])
  denied(await read(two, business.recordId))
  refusal(await claim(two, business.registrationNumber, code))
  phase = 'claim race and membership'
  const race = await Promise.all([claim(one, other.registrationNumber, otherCode), claim(two, other.registrationNumber, otherCode)])
  assert.deepEqual(race.map(result => result.status).sort(), [200, 422])
  refusal(race.find(result => result.status === 422))
  const memberships = await request(steward, product + '/records/business-claim-memberships', undefined, profile.steward)
  assert.equal(memberships.status, 200)
  const rows = JSON.parse(memberships.text).items.map(item => ({ id: item.recordId, ...item.domainData }))
  const links = rows.filter(row => row.businessId === business.recordId && row.active)
  assert.equal(links.length, 1)
  assert.equal(links[0].principal, 'synthetic-claimant-one')
  assert.equal(rows.filter(row => row.businessId === other.recordId && row.active).length, 1)
  phase = 'deactivation and reissue'
  const deactivate = await request(steward, product + '/actions/deactivate-business-claim', {
    input: { businessId: business.recordId, membershipId: links[0].id },
  }, profile.steward)
  assert.equal(deactivate.status, 200)
  denied(await read(one, business.recordId))
  refusal(await claim(one, business.registrationNumber, code))
  const freshCode = proof()
  await issue(steward, business.recordId, freshCode)
  assert.equal((await claim(one, business.registrationNumber, freshCode)).status, 200)
  assert.equal((await read(one, business.recordId)).status, 200)
  await writeFile(proofTarget, JSON.stringify(business), { mode: 0o600, flag: 'wx' })
  console.log('External claimant browser proof passed with the disposable OIDC provider and ThunderID exchange.')
} catch (error) {
  // Playwright's diagnostics can include callback query strings.
  const status = Number.isInteger(error?.actual) ? ' (received ' + error.actual + ')' : ''
  console.error('Claim browser proof failed during ' + phase + status + '.')
  process.exitCode = 1
} finally {
  await browser.close()
}
