// Drive the reviewed-notice workflow on a running reference host. People
// sign in through Session with the issuer's own sign-in flow, as a browser
// would, and act through the published gateway; the intake backend acts with
// its machine client in the private namespace. Prints one JSON receipt that
// holds identifiers and outcomes, never a token, password or field value
// beyond the synthetic applicant's.
//
//   reviewed-notice-journey.mjs REFERENCE_CONFIG APP_PORT ISSUER_PORT compose ARGS...
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { join } from 'node:path'
import { setTimeout as pause } from 'node:timers/promises'
import { isDeepStrictEqual } from 'node:util'
import { json, referenceHost } from './reference-browser.mjs'
import { retainedReview } from './reviewed-notice-rollback.mjs'

const [config, appPort, issuerPort, ...composeArgs] = process.argv.slice(2)
const { Browser, compose, inProducts } = referenceHost({ config, appPort, issuerPort, composeArgs })
const receipt = JSON.parse(readFileSync(join(config, 'thunderid/identity-receipt.json'), 'utf8'))
const password = name => readFileSync(join(config, 'people', name), 'utf8')
const applicant = { name: 'Amina Example', email: 'amina@example.invalid', amount: 1200 }

const intake = (...args) => JSON.parse(compose('run', '-T', '--rm', '--no-deps', 'intake', ...args).trim().split('\n').at(-1))

async function status(runId, until, seconds) {
  const deadline = Date.now() + seconds * 1000
  for (;;) {
    const run = intake('status', runId)
    if (until(run)) return run
    assert.ok(Date.now() < deadline, 'The run did not reach the expected state: ' + JSON.stringify({ state: run.state, step: run.step, failureCode: run.failureCode, failurePath: run.failurePath }))
    await pause(2000)
  }
}

const proof = { checks: [] }
const check = (name, detail = {}) => proof.checks.push({ name, ...detail })
const bootstrapUser = id => {
  const user = receipt.users[id]
  assert.equal(user?.kind, 'user')
  return { issuer: receipt.issuer, subject: user.sub }
}

// Strictness first: the published app port speaks only TLS.
const plain = await new Promise(resolve => {
  const outgoing = httpRequest({ host: '127.0.0.1', port: appPort, path: '/session/me', timeout: 5000 }, response => {
    response.resume()
    resolve(response.statusCode)
  })
  outgoing.on('timeout', () => outgoing.destroy(new Error('timeout')))
  outgoing.on('error', () => resolve('refused'))
  outgoing.end()
})
assert.equal(plain, 'refused', 'Plain HTTP reached an HTTP listener on the app port.')
check('plain-http-refused')
async function checkGateway() {
  const anonymous = await new Browser().app('/casework/v1/review-tasks?queue=applications&accessProfile=staff')
  assert.equal(anonymous.status, 401)
  assert.equal(json(anonymous).code, 'session.expired')
}
await checkGateway()
check('anonymous-module-call-refused', { status: 401 })

// The administrator staffs the queue through the gateway.
const administrator = new Browser()
await administrator.signIn('/admin/', 'reference-review-admin', password('REVIEW_ADMIN_PASSWORD'))
const directory = await administrator.app('/casework/v1/directory?accessProfile=administrator')
assert.equal(directory.status, 200, 'The administrator could not read the directory.')
const staffed = await administrator.app('/casework/v1/directory/bootstrap?accessProfile=administrator', {
  method: 'POST', headers: { 'If-Match': `"${json(directory).revision}"`, 'Idempotency-Key': randomUUID() },
  body: { teamId: 'reviewers', queueId: 'applications', supervisors: [], staff: [bootstrapUser('reference-reviewer')] },
})
assert.ok(staffed.status >= 200 && staffed.status < 300, 'Directory bootstrap answered HTTP ' + staffed.status)
check('administrator-staffed-queue', { status: staffed.status })

// The intake backend files the application and starts its run.
const started = intake('start', applicant.name, applicant.email, String(applicant.amount))
proof.applicationId = started.applicationId
proof.runId = started.runId
const waiting = await status(started.runId, run => run.step === 'await-review', 90)
assert.equal(waiting.state, 'running')
check('run-waits-for-review', { step: waiting.step })

let switchProducts
if ([process.env.REFERENCE_SERVICE_RUNTIME_ROLLBACK, process.env.REFERENCE_COMPACT_ROLLBACK].includes('1')) {
  switchProducts = retainedReview({ config, appPort, issuerPort, composeArgs, compose, inProducts, checkGateway })
  const milliseconds = await switchProducts('native')
  const retained = intake('status', started.runId)
  assert.equal(retained.runId, started.runId)
  assert.equal(retained.state, 'running')
  assert.equal(retained.step, waiting.step)
  check('retained-review-on-native', { milliseconds })
}

// The reviewer signs in, reads, claims and approves through the gateway.
const reviewer = new Browser()
await reviewer.signIn('/review/', 'reference-reviewer', password('REVIEWER_PASSWORD'))
const refused = await reviewer.app('/casework/v1/directory?accessProfile=administrator')
assert.equal(refused.status, 403, 'Casework let a reviewer act as administrator.')
check('reviewer-refused-administrator-route', { status: refused.status })
const record = await reviewer.app(`/registry/applications/v1/records/applications/${started.applicationId}?accessProfile=application-reviewer`)
assert.equal(record.status, 200, 'The reviewer could not read the application.')
const facts = json(record).data.domainData
assert.equal(facts.applicantName, applicant.name)
assert.ok(!('email' in facts), 'BReg disclosed the address to the reviewer.')
check('reviewer-reads-application-without-address')

let task
for (const deadline = Date.now() + 30_000; !task; await pause(1000)) {
  const listed = await reviewer.app('/casework/v1/review-tasks?queue=applications&accessProfile=staff')
  assert.equal(listed.status, 200, 'The reviewer could not list the queue.')
  task = json(listed).items.find(item => item.state === 'open')
  assert.ok(task || Date.now() < deadline, 'No open review task reached the queue.')
}
const context = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/context?accessProfile=staff`)
assert.equal(context.status, 200)
assert.deepEqual(json(context).context.snapshot,
  { applicantName: applicant.name, benefitProgram: 'housing-support', requestedAmount: applicant.amount })
const claim = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/claim?accessProfile=staff`, {
  method: 'POST', headers: { 'If-Match': `"${task.revision}"`, 'Idempotency-Key': randomUUID() },
})
assert.ok(claim.status >= 200 && claim.status < 300, 'Claim answered HTTP ' + claim.status)
const current = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}?accessProfile=staff`)
assert.equal(current.status, 200)
const decided = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/decisions?accessProfile=staff`, {
  method: 'POST', headers: { 'If-Match': `"${json(current).revision}"`, 'Idempotency-Key': randomUUID() },
  body: { decision: { type: 'approve', outcome: 'approved' } },
})
assert.equal(decided.status, 204, 'The decision answered HTTP ' + decided.status)
proof.taskId = task.taskId
check('reviewer-approved-through-gateway')

// Casework's completion wakes the run; it rereads BReg and asks Messaging.
const finished = await status(started.runId, run => run.state !== 'running', 120)
assert.equal(finished.state, 'finished')
assert.equal(finished.outcome, 'notice-accepted')
proof.messageId = finished.output.messageId
proof.resultId = finished.output.resultId
check('run-finished-notice-accepted')

// One test-only probe waits inside the products' namespace, where the mail
// sink listens on loopback.
const mailboxProbe = readFileSync(new URL('./reviewed-notice-mailbox.mjs', import.meta.url), 'utf8')
const mailbox = JSON.parse(inProducts(mailboxProbe))
assert.deepEqual(mailbox, [{ to: [applicant.email], subject: 'Application approved' }])
check('one-notice-delivered-to-the-address-on-record')

if (switchProducts) {
  const milliseconds = await switchProducts('common')
  const returned = intake('status', started.runId)
  assert.equal(returned.runId, started.runId)
  assert.equal(returned.state, 'finished')
  assert.equal(returned.outcome, 'notice-accepted')
  assert.ok(isDeepStrictEqual(returned.output, finished.output), 'The workflow result changed on return.')
  assert.ok(isDeepStrictEqual(JSON.parse(inProducts(mailboxProbe)), mailbox), 'The delivered notice changed on return.')
  check('confirmed-same-result-on-common', { milliseconds })
}

if (process.env.REFERENCE_COMPACT_IMAGE) {
  // Messaging may not log in to its database while the shared process starts.
  const messagingLogin = attribute => compose('exec', '-T', '--user', 'postgres', 'postgres', 'psql', '--username', 'postgres',
    '--dbname', 'postgres', '--set', 'ON_ERROR_STOP=1', '--command', 'ALTER ROLE notice_messaging_runtime ' + attribute)
  const ready = (...ports) => JSON.parse(inProducts(`
    import { setTimeout as pause } from 'node:timers/promises'
    const ready = port => fetch('http://127.0.0.1:' + port + '/ready', { signal: AbortSignal.timeout(2000) })
      .then(response => response.ok, () => false)
    const deadline = performance.now() + 90_000
    for (const port of ${JSON.stringify(ports)}) {
      while (!await ready(port)) {
        if (performance.now() >= deadline) throw new Error('Product not ready on port ' + port)
        await pause(250)
      }
    }
    console.log(await ready(8107))
  `))
  messagingLogin('NOLOGIN')
  compose('restart', 'compact')
  assert.equal(ready(8100, 8500, 8108), false, 'Messaging served without its database.')
  assert.equal(intake('status', started.runId).state, 'finished')
  const refused = compose('logs', '--no-color', '--no-log-prefix', 'compact').split('\n')
    .filter(line => line.includes('failed to start and is not serving'))
  assert.ok(refused.length > 0 && refused.every(line => line.includes('"product":"messaging"')),
    'The log does not name Messaging as the only product that failed to start.')
  messagingLogin('LOGIN')
  assert.equal(ready(8107), true)
  check('others-serve-while-one-product-has-no-database')
}

console.log(JSON.stringify(proof, null, 2))
