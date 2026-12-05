// One registrar signs in through the chart's Session gateway, loads the frozen
// page, registers a synthetic business through the function host and reads
// the Record back through the same session. Prints a JSON receipt.
import assert from 'node:assert/strict'
import { createHash, randomUUID, X509Certificate } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { isAbsolute, join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [playwright, config, bundle] = process.argv.slice(2)
if (![playwright, config, bundle].every(path => path && isAbsolute(path))) {
  throw new Error('Pass absolute paths to the Playwright module, the reference inputs and the frozen bundle.')
}
const origin = 'https://127.0.0.1:8443'
const issuer = 'https://identity.reference.test:9443'
const accessProfile = 'business-registrar'

const pins = await Promise.all(['app', 'issuer'].map(async name => {
  const certificate = new X509Certificate(await readFile(join(config, name + '-tls', name + '.crt')))
  return createHash('sha256').update(certificate.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
}))
const { chromium } = await import(pathToFileURL(playwright))
const browser = await chromium.launch({
  args: [
    '--host-resolver-rules=MAP identity.reference.test 127.0.0.1',
    '--no-proxy-server',
    '--ignore-certificate-errors-spki-list=' + pins.join(','),
  ],
})
try {
  const context = await browser.newContext()
  const authorizationHeaders = []
  context.on('request', request => {
    if (new URL(request.url()).origin === origin && request.headers().authorization) {
      authorizationHeaders.push(request.url())
    }
  })
  const page = await context.newPage()
  page.setDefaultTimeout(20_000)

  await page.goto(origin + '/apply/')
  await page.waitForURL(url => url.origin === issuer)
  const password = (await readFile(join(config, 'browser-passwords', 'REGISTRAR_PASSWORD'), 'utf8')).trim()
  await page.getByRole('textbox', { name: /username/i }).fill('reference-registrar')
  await page.locator('input[type=password]').fill(password)
  await page.getByRole('button', { name: /sign in/i }).click()
  await page.waitForURL(origin + '/apply/')
  const me = await page.evaluate(async () => (await fetch('/session/me')).json())
  assert.equal(me.signIn, 'registrar')
  assert.ok(typeof me.claims?.sub === 'string' && me.claims.sub.length > 0)

  const manifest = JSON.parse(await readFile(join(bundle, 'manifest.json'), 'utf8'))
  const assets = {}
  for (const [file, path] of [['index.html', ''], ['app.js', 'app.js'], ['service.css', 'service.css']]) {
    const expected = createHash('sha256').update(await readFile(join(bundle, manifest.staticOutput, file))).digest('hex')
    const actual = await page.evaluate(async path => {
      const response = await fetch(path)
      const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', await response.arrayBuffer()))
      return { status: response.status, digest: Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('') }
    }, '/apply/' + path)
    assert.deepEqual(actual, { status: 200, digest: expected }, file)
    assets[file] = expected
  }

  const legalName = 'Synthetic cluster business'
  const registrationNumber = 'CLUSTER-' + randomUUID().slice(0, 8)
  await page.locator('#legal-name').fill(legalName)
  await page.locator('#registration-number').fill(registrationNumber)
  const submitted = page.waitForResponse(response =>
    response.url() === origin + '/api/functions/register-business' && response.request().method() === 'POST')
  await page.getByRole('button', { name: 'Register business', exact: true }).click()
  const answer = await submitted
  assert.equal(answer.status(), 200)
  const { recordId } = await answer.json()
  assert.match(recordId, /^[0-9a-f-]{36}$/i)

  const read = await page.evaluate(async ({ path, profile }) => {
    const response = await fetch(path, {
      cache: 'no-store',
      headers: { 'Registry-Client': 'page', 'Registry-Access-Profile': profile },
    })
    return { status: response.status, body: await response.json() }
  }, { path: '/registry/businesses/v1/records/businesses/' + encodeURIComponent(recordId), profile: accessProfile })
  assert.equal(read.status, 200)
  assert.equal(JSON.stringify(read.body).includes(registrationNumber), true)
  assert.deepEqual(authorizationHeaders, [])

  console.log(JSON.stringify({
    signedIn: 'registrar',
    assets,
    registered: { status: answer.status(), recordId },
    readBack: { status: read.status },
    noBrowserAuthorizationHeader: true,
  }, null, 2))
} finally {
  await browser.close()
}
