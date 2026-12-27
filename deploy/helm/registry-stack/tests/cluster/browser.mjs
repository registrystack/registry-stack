// One registrar signs in through the chart's Session gateway, loads the frozen
// page, registers a synthetic business through the function host and reads
// the Record back through the same session. Prints a JSON receipt.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID, X509Certificate } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { isAbsolute, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { setTimeout as pause } from 'node:timers/promises'
import { registerBusiness } from '../../../../examples/business-registration/tests/browser-registration.mjs'
import { eventually } from '../../../../examples/business-registration/tests/live-function-faults.mjs'
import { functionStreamLogsMatch, proveFunctionStreams } from '../../../../examples/business-registration/tests/live-function-streams.mjs'
import { callPage } from './browser-request.mjs'

const [playwright, config, bundle, namespace, applicationSelector] = process.argv.slice(2)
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
  const authorizationHeaders = []
  async function signIn(path, username, passwordFile, kind) {
    const context = await browser.newContext()
    context.on('request', request => {
      if (new URL(request.url()).origin === origin && request.headers().authorization) {
        authorizationHeaders.push(new URL(request.url()).pathname)
      }
    })
    const page = await context.newPage()
    page.setDefaultTimeout(20_000)
    await page.goto(origin + path)
    await page.waitForURL(url => url.origin === issuer)
    const password = (await readFile(join(config, 'browser-passwords', passwordFile), 'utf8')).trim()
    await page.getByRole('textbox', { name: /username/i }).fill(username)
    await page.locator('input[type=password]').fill(password)
    await page.getByRole('button', { name: /sign in/i }).click()
    await page.waitForURL(origin + path)
    const me = await page.evaluate(async () => (await fetch('/session/me')).json())
    assert.equal(me.signIn, kind)
    assert.ok(typeof me.claims?.sub === 'string' && me.claims.sub.length > 0)
    return { page, subject: me.claims.sub }
  }

  const registrar = await signIn('/apply/', 'reference-registrar', 'REGISTRAR_PASSWORD', 'registrar')
  const { page } = registrar
  const calls = await proveFunctionStreams({
    appPort: new URL(origin).port, config,
    async cookieHeader(path) {
      const cookies = await page.context().cookies(origin + path)
      return cookies.map(({ name, value }) => name + '=' + value).join('; ')
    },
  })
  await eventually(() => {
    // kubectl combines host outcomes and function logs on stdout. Keep diagnostics private.
    let output
    try {
      output = execFileSync('kubectl', [
        '-n', namespace, 'logs', '-l', applicationSelector, '--all-containers', '--tail=-1',
      ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 60_000, maxBuffer: 16 << 20 })
    } catch {
      throw new Error('Could not collect application logs.')
    }
    return functionStreamLogsMatch(calls, output)
  }, 'The application logs did not confirm the streamed calls.')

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
  const { status: registrationStatus, recordId } = await registerBusiness(page, origin, { legalName, registrationNumber })

  const read = await page.evaluate(async ({ path, profile }) => {
    const response = await fetch(path, {
      cache: 'no-store',
      headers: { 'Registry-Client': 'page', 'Registry-Access-Profile': profile },
    })
    return { status: response.status, body: await response.json() }
  }, { path: '/registry/businesses/v1/records/businesses/' + encodeURIComponent(recordId), profile: accessProfile })
  assert.equal(read.status, 200)
  assert.equal(JSON.stringify(read.body).includes(registrationNumber), true)

  const connections = await callPage(page, '/api/functions/register-business?connections-proof=1', { method: 'POST' })
  assert.equal(connections.status, 200, 'The connection proof did not finish.')
  assert.deepEqual(connections.body, { postgresTls: true, wrongIdentityRefused: true, tcpTls: true })

  const reviewer = await signIn('/apply/', 'reference-registrar-two', 'SECOND_REGISTRAR_PASSWORD', 'registrar')
  assert.notEqual(reviewer.subject, registrar.subject)
  const admin = await signIn('/admin/', 'reference-review-admin', 'ADMIN_REVIEW_PASSWORD', 'casework-admin')
  const queue = 'reviews'
  const staffed = await callPage(admin.page, '/casework-admin/v1/directory/bootstrap?accessProfile=administrator', {
    method: 'POST', match: '"0"',
    body: { teamId: 'reviewers', staff: [{ issuer, subject: reviewer.subject }], supervisors: [], queueId: queue },
  })
  assert.equal(staffed.status, 200, 'The administrator did not staff the review queue.')
  const base = '/registry/businesses/v1'
  const code = 'CLUSTER-REVIEW-' + randomUUID().slice(0, 8)
  const created = await callPage(page, base + '/records/records?accessProfile=operator', {
    method: 'POST', body: { data: { code, registrationNumber: code, status: 'retired', label: 'Synthetic cluster review' } },
  })
  assert.equal(created.status, 201, 'The operator did not create the review record.')
  const draft = await callPage(page, base + '/actions/correct-status/proposals?accessProfile=operator', {
    method: 'POST', body: { input: { subjectId: created.body.data.recordId, status: 'active' } },
  })
  assert.equal(draft.status, 201, 'The operator did not draft the proposed correction.')
  const proposal = draft.body.id
  const submittedProposal = await callPage(page, base + '/proposals/' + proposal + '/submit?accessProfile=operator', {
    method: 'POST', body: {}, match: draft.etag,
  })
  assert.equal(submittedProposal.status, 200, 'The operator did not submit the proposal.')
  let task
  for (const deadline = Date.now() + 120_000; !task; await pause(250)) {
    const inbox = await callPage(reviewer.page, '/casework/v1/review-tasks?queue=' + queue + '&accessProfile=staff')
    assert.equal(inbox.status, 200, 'The reviewer could not list the queue.')
    task = inbox.body.items.find(item => item.subject?.id === proposal)
    assert.ok(task || Date.now() < deadline, 'The BReg proposal did not reach the queue.')
  }
  const taskPath = '/casework/v1/review-tasks/' + task.taskId
  const claim = await callPage(reviewer.page, taskPath + '/claim?accessProfile=staff', {
    method: 'POST', match: '"' + task.revision + '"',
  })
  assert.equal(claim.status, 200, 'The reviewer could not claim the task.')
  const review = await callPage(reviewer.page, taskPath + '/context?accessProfile=staff')
  assert.equal(review.status, 200, 'Casework did not return live BReg context to the reviewer.')
  const { currentStatus, proposedStatus } = review.body.context.projection.display
  assert.deepEqual({ currentStatus, proposedStatus }, { currentStatus: 'retired', proposedStatus: 'active' })
  assert.deepEqual(authorizationHeaders, [])

  console.log(JSON.stringify({
    signedIn: 'registrar',
    assets,
    registered: { status: registrationStatus, recordId },
    readBack: { status: read.status },
    connections: connections.body,
    review: { proposalId: proposal, status: review.status, currentStatus, proposedStatus },
    noBrowserAuthorizationHeader: true,
  }, null, 2))
} finally {
  await browser.close()
}
