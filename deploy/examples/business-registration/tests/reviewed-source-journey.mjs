// Drive the reviewed-source service on a running reference host. People sign
// in through Session with the issuer's own sign-in flow, as a browser would,
// and act through the published gateway. The operator files a record and
// proposes a correction in BReg; BReg files the proposal with Casework; the
// reviewer decides it in Casework, which reads the record live from BReg with
// the reviewer's own BReg token that Session's sender adds. Prints one JSON
// receipt that holds identifiers and outcomes, never a token or password.
//
//   reviewed-source-journey.mjs REFERENCE_CONFIG APP_PORT ISSUER_PORT compose ARGS...
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { setTimeout as pause } from 'node:timers/promises'
import { json, referenceHost } from './reference-browser.mjs'
import { pairViolations } from './source-pairs.mjs'
import { holdsToken } from './tokens.mjs'

const [config, appPort, issuerPort, ...composeArgs] = process.argv.slice(2)
const { Browser, compose } = referenceHost({ config, appPort, issuerPort, composeArgs })
// The sender's route shapes. REFERENCE_SOURCE_SHAPES names another copy of
// the file when the recipe runs outside this repository.
const shapes = JSON.parse(readFileSync(process.env.REFERENCE_SOURCE_SHAPES
  || new URL('../../../../products/casework/contracts/source-pair-routes.json', import.meta.url), 'utf8')).shapes
const receipt = JSON.parse(readFileSync(join(config, 'thunderid/identity-receipt.json'), 'utf8'))
const password = name => readFileSync(join(config, 'people', name), 'utf8')
const marked = response => response.headers['registry-session-answer'] === '1'
// The record's label is outside what the reviewer may read.
const canary = 'PRIVATE-CANARY-' + randomUUID()

const proof = { checks: [] }
const check = (name, detail = {}) => proof.checks.push({ name, ...detail })
const success = (response, label) =>
  assert.ok(response.status >= 200 && response.status < 300, label + ' answered HTTP ' + response.status)

// Every call that reached Casework, as Casework's side of the relay recorded
// it: the method, the path and whether the source pair came with it.
function caseworkCalls() {
  return compose('logs', '--no-color', '--no-log-prefix', 'upstreams').split('\n')
    .filter(line => line.startsWith('{') && line.includes('"review-tasks"'))
    .map(line => JSON.parse(line))
}

// The administrator staffs the queue on the administration route.
const administrator = new Browser()
await administrator.signIn('/admin/', 'reference-review-admin', password('REVIEW_ADMIN_PASSWORD'))
const directory = await administrator.app('/casework-admin/v1/directory?accessProfile=administrator')
assert.equal(directory.status, 200, 'The administrator could not read the directory.')
const staffed = await administrator.app('/casework-admin/v1/directory/bootstrap?accessProfile=administrator', {
  method: 'POST', headers: { 'If-Match': `"${json(directory).revision}"`, 'Idempotency-Key': randomUUID() },
  body: { teamId: 'reviewers', queueId: 'reviews', supervisors: [], staff: [{ issuer: receipt.issuer, subject: 'reference-reviewer' }] },
})
success(staffed, 'Directory bootstrap')
check('administrator-staffed-queue', { status: staffed.status })

// The operator files a record and proposes a correction; submitting it files
// the proposal with Casework.
const operator = new Browser()
await operator.signIn('/operate/', 'reference-operator', password('OPERATOR_PASSWORD'))
const code = 'SOURCE-' + randomUUID().slice(0, 8).toUpperCase()
const created = await operator.app('/registry/v1/records/records?accessProfile=operator', {
  method: 'POST', headers: { 'Idempotency-Key': randomUUID() },
  body: { data: { code, registrationNumber: code + '-REG', status: 'retired', label: canary } },
})
assert.equal(created.status, 201, 'The operator could not file the record: HTTP ' + created.status)
const recordId = json(created).data.recordId
const draft = await operator.app('/registry/v1/actions/correct-status/proposals?accessProfile=operator', {
  method: 'POST', headers: { 'Idempotency-Key': randomUUID() },
  body: { input: { subjectId: recordId, status: 'active' } },
})
assert.equal(draft.status, 201, 'The operator could not start the proposal: HTTP ' + draft.status)
const proposalId = json(draft).id
const submitted = await operator.app(`/registry/v1/proposals/${proposalId}/submit?accessProfile=operator`, {
  method: 'POST', headers: { 'If-Match': draft.headers.etag, 'Idempotency-Key': randomUUID() }, body: {},
})
assert.equal(submitted.status, 200, 'The operator could not submit the proposal: HTTP ' + submitted.status)
assert.equal(json(submitted).state, 'submitted')
proof.recordId = recordId
proof.proposalId = proposalId
check('operator-submitted-correction')

// The reviewer signs in once and gets both tokens of the pair. Every Casework
// call below is one the sender sends with the reviewer's BReg token.
const reviewer = new Browser()
await reviewer.signIn('/review/', 'reference-reviewer', password('REVIEWER_PASSWORD'))
let task
for (const deadline = Date.now() + 60_000; !task; await pause(1000)) {
  const listed = await reviewer.app('/casework/v1/review-tasks?queue=reviews&accessProfile=staff')
  assert.equal(listed.status, 200, 'The reviewer could not list the queue: HTTP ' + listed.status)
  task = json(listed).items.find(item => item.subject?.id === proposalId)
  assert.ok(task || Date.now() < deadline, 'The submitted proposal did not reach the queue.')
}
check('reviewer-inbox-holds-the-proposal')
const claimed = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/claim?accessProfile=staff`, {
  method: 'POST', headers: { 'If-Match': `"${task.revision}"`, 'Idempotency-Key': randomUUID() },
})
success(claimed, 'Claim')
check('reviewer-claimed')

// Casework has no copy of the record: the current status comes from BReg at
// read time, under the reviewer's own BReg profile, and the label stays out.
const contextPath = `/casework/v1/review-tasks/${task.taskId}/context?accessProfile=staff`
const context = await reviewer.app(contextPath)
assert.equal(context.status, 200, 'The reviewer could not read the live context: HTTP ' + context.status)
assert.ok(!marked(context), 'A Casework answer carried the session marker.')
const display = json(context).context.projection.display
assert.equal(display.currentStatus, 'retired', 'The context does not hold the record status BReg has now.')
assert.equal(display.proposedStatus, 'active')
assert.ok(!context.body.toString('utf8').includes(canary), 'The reviewer saw a field outside the reviewer profile.')
check('reviewer-reads-live-source-context', { currentStatus: display.currentStatus })

// A sender operation with another spelling of its identifier stops at the
// session service's check: a marked refusal, and nothing reaches Casework.
const respelledPath = `/casework/v1/review-tasks/${task.taskId.toUpperCase()}/context?accessProfile=staff`
const respelled = await reviewer.app(respelledPath)
assert.equal(respelled.status, 403, 'A respelled sender operation answered HTTP ' + respelled.status)
assert.ok(marked(respelled), 'The respelled sender operation was not refused by the session service.')
assert.equal(json(respelled).code, 'session.refused')
check('respelled-operation-refused-at-check', { status: respelled.status })

// A path that names no sender operation takes the ordinary Casework route:
// only the Casework token goes, so Casework has no source to read.
const nearMissPath = `/casework/v1/review-tasks/${task.taskId}/context/?accessProfile=staff`
const nearMiss = await reviewer.app(nearMissPath)
assert.notEqual(nearMiss.status, 200, 'A call outside the sender shapes read the source.')
assert.ok(!marked(nearMiss), 'The near miss was answered by the session service, not Casework.')
assert.ok(!nearMiss.body.toString('utf8').includes('currentStatus'), 'The near miss returned source data.')
check('near-miss-reads-no-source', { status: nearMiss.status })

// A write from another site on a sender route stops at the gateway.
const crossSite = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/decisions?accessProfile=staff`, {
  method: 'POST', headers: { Origin: 'https://elsewhere.example', 'If-Match': '"1"', 'Idempotency-Key': randomUUID() },
  body: { decision: { type: 'approve', outcome: 'approved' } },
})
assert.equal(crossSite.status, 403, 'The gateway let a cross-site write through: HTTP ' + crossSite.status)
assert.ok(!marked(crossSite), 'The cross-site refusal should be the gateway\'s, unmarked.')
check('cross-site-write-refused-at-gateway', { status: crossSite.status })

// A body over the sender's bound is the sender's own answer, marked.
const oversize = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/decisions?accessProfile=staff`, {
  method: 'POST', headers: { 'If-Match': '"1"', 'Idempotency-Key': randomUUID() },
  body: JSON.stringify({ decision: { type: 'approve', outcome: 'approved' }, padding: 'x'.repeat(70_000) }),
})
assert.equal(oversize.status, 413, 'The sender took an over-size body: HTTP ' + oversize.status)
assert.ok(marked(oversize), 'The sender\'s over-size answer is not marked.')
assert.equal(json(oversize).code, 'session.refused')
check('oversize-body-marked-at-sender', { status: oversize.status })

// The reviewer decides.
const current = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}?accessProfile=staff`)
assert.equal(current.status, 200)
const decided = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/decisions?accessProfile=staff`, {
  method: 'POST', headers: { 'If-Match': `"${json(current).revision}"`, 'Idempotency-Key': randomUUID() },
  body: { decision: { type: 'approve', outcome: 'approved' } },
})
assert.equal(decided.status, 204, 'The decision answered HTTP ' + decided.status)
proof.taskId = task.taskId
check('reviewer-approved-through-sender')

// What reached Casework: the sender's calls carry the pair with the profile
// Session chose; the near miss carries none; the refused writes never left
// the gateway or the sender. Envoy writes its access log in batches, so wait
// for the decision, the last call, to appear. A header that did not come is
// logged as null.
// Casework sees each path without the gateway's /casework prefix.
const decisionPath = `/casework/v1/review-tasks/${task.taskId}/decisions?accessProfile=staff`
let calls = []
const reached = (method, path) =>
  calls.filter(call => call.method === method && call.path === path.replace(/^\/casework/, ''))
for (const deadline = Date.now() + 30_000; !reached('POST', decisionPath).length; await pause(1000)) {
  assert.ok(Date.now() < deadline, 'Casework\'s relay did not record the decision.')
  calls = caseworkCalls()
}
const [sent] = reached('GET', contextPath)
assert.deepEqual(sent && [sent.sourceProfile, sent.sourceAuthorization], ['reviewer', 'B'],
  'The sender did not bring the source pair to Casework.')
assert.equal(reached('GET', nearMissPath).length, 1, 'The near miss did not reach Casework once.')
assert.equal(reached('GET', respelledPath).length, 0, 'A respelled sender operation reached Casework.')
assert.equal(reached('POST', decisionPath).length, 1, 'A refused write reached Casework.')
// Every call: the whole pair exactly when it matches a sender shape.
const violations = pairViolations(calls, shapes, 'reviewer')
assert.deepEqual(violations, [], 'A Casework call broke the source pair rule.')
check('casework-saw-the-pair-only-on-sender-calls', { calls: calls.length })

// No answer any browser received holds a token value, in a header or the
// body. Only the count of answers is reported.
const received = [operator, reviewer, administrator].flatMap(browser => browser.received)
const leaking = received.filter(response => holdsToken(JSON.stringify(response.headers)) || holdsToken(response.body.toString('latin1')))
assert.equal(leaking.length, 0, leaking.length + ' browser answer(s) held a token value.')
check('browser-answers-hold-no-token', { answers: received.length })

console.log(JSON.stringify(proof, null, 2))
