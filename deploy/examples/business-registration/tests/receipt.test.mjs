import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, X509Certificate } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createServer as createHttpsServer, get as httpsGet } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { BrowserAuthorizationError, BrowserAuthorizationEvidence, browserAuthorizationReceiptRows, browserStages, logoutCheckpoints, readBrowserAuthorizationRecords, withIssuerLogoutCallback } from './browser-authorization.mjs'
import { browserEvidenceHeader, createBrowserHeaderRecorder, startBrowserEdge } from './browser-edge.mjs'
import { checkReviewResult, reviewAfterReload, reviewSeededTask } from './browser-review.mjs'
import { registerBusiness } from './browser-registration.mjs'
import { assertReceipt } from './receipt.mjs'

test('the registration smoke confirms HTTP 200 and reads the Record ID from the rendered page', async t => {
  const origin = 'https://127.0.0.1'
  const recordId = '12345678-1234-4123-8123-123456789abc'
  const input = { legalName: 'Example business', registrationNumber: 'EXAMPLE-001' }
  const status = t.mock.fn(() => 200)
  const waitFor = t.mock.fn(async () => {})
  const fill = t.mock.fn(async () => {})
  const click = t.mock.fn(async () => {})
  const json = t.mock.fn(async () => { throw new Error('Chromium response body unavailable') })
  const page = {
    locator: selector => selector === '#record-id' ? { textContent: async () => recordId } : { fill },
    getByRole: role => role === 'button' ? { click } : { waitFor },
    waitForResponse: async matches => {
      const response = (path, method) => ({
        url: () => origin + path, request: () => ({ method: () => method }), status, json,
      })
      assert.equal(matches(response('/api/functions/register-business', 'GET')), false)
      assert.equal(matches(response('/session/me', 'POST')), false)
      const posted = response('/api/functions/register-business', 'POST')
      assert.equal(matches(posted), true)
      return posted
    },
  }

  assert.deepEqual(await registerBusiness(page, origin, input), { status: 200, recordId })
  assert.deepEqual(fill.mock.calls.map(({ arguments: args }) => args), [[input.legalName], [input.registrationNumber]])
  assert.equal(click.mock.callCount(), 1)
  assert.equal(waitFor.mock.callCount(), 1)
  assert.equal(json.mock.callCount(), 0)

  status.mock.mockImplementation(() => 503)
  await assert.rejects(registerBusiness(page, origin, input), { name: 'AssertionError' })
  assert.equal(waitFor.mock.callCount(), 1)
})

const edgeRow = (id, fields = {}) => ({
  id, headerNames: [], route: 'other', method: 'other',
  upstreamHeaders: false, downstreamFinished: false, downstreamClosed: false, ...fields,
})
const receiptRow = (id, fields = {}) => ({ id, headerNames: [], ...fields })
const recordedRequests = [edgeRow('app-1'), edgeRow('issuer-1')]
const ledgerLine = (id, fields = {}) => JSON.stringify({
  id, headerNames: [], route: 'other', method: 'other', ...fields,
}) + '\n'
const eventLine = (id, event, extra = {}) => JSON.stringify({ id, event, ...extra }) + '\n'
const browserAuthorization = {
  observedRequestIds: ['app-1', 'issuer-1'], recordedRequests: [receiptRow('app-1'), receiptRow('issuer-1')],
}

const baseline = {
  distinctSubjects: true,
  separateContexts: true,
  assetSha256: Object.fromEntries(['index.html', 'app.js', 'service.css'].map(name => [name, 'a'.repeat(64)])),
  formSubmissions: [200, 200],
  owningRecordReads: [200, 200],
  first: { signOut: 303, recordAfterSignOut: 401, staleCookieSent: true, staleCookie: 401, signInRequired: true },
  second: { sameSubjectAfterFirstSignOut: true, owningRead: 200 },
  noBrowserAuthorizationHeader: true,
  browserAuthorization,
}

const casework = {
  reviewerSignIns: 1,
  authorizedAudiences: ['urn:example:business-register', 'urn:example:standalone-decision'],
  sameReviewerSubject: true,
  businessRead: 200,
  caseworkRead: 200,
  producerRead: 200,
  review: { claim: 200, context: 200, decision: 204, task: 200, ownDecisions: 200, sameReceipt: true,
    recoveredAfterReload: true, decisionPosts: 1 },
  reviewerAdminRefusal: { status: 403, code: 'profile.not-authorized' },
  citizenCaseworkRefusal: { status: 403, code: 'profile.not-authorized' },
  noBrowserAuthorizationHeader: true,
  browserAuthorization,
}

test('the browser proof reads the registered record from the page if DevTools lost the response body', async () => {
  const origin = 'https://app.example.test'
  const recordId = '7d8bf719-b74f-49f8-8f43-a347f96dc360'
  const fields = {}
  let clicked = false
  let rendered = false
  const page = {
    locator: selector => ({
      fill: async value => { fields[selector] = value },
      textContent: async () => {
        assert.equal(selector, '#record-id')
        assert.ok(rendered)
        return recordId
      },
    }),
    waitForResponse: async matches => {
      assert.ok(matches({
        url: () => origin + '/api/functions/register-business', request: () => ({ method: () => 'POST' }),
      }))
      return {
        status: () => 200,
        json: async () => { throw new Error('No resource with given identifier found') },
      }
    },
    getByRole: (role, { name }) => {
      if (role === 'button') {
        assert.equal(name, 'Register business')
        return { click: async () => { clicked = true } }
      }
      assert.deepEqual([role, name], ['heading', 'Business registered'])
      return { waitFor: async () => { assert.ok(clicked); rendered = true } }
    },
  }
  const input = { legalName: 'Synthetic business for registrar', registrationNumber: 'LOGOUT-test' }
  const registered = await registerBusiness(page, origin, input)
  assert.deepEqual(registered, { status: 200, recordId })
  assert.deepEqual(fields, {
    '#legal-name': input.legalName,
    '#registration-number': input.registrationNumber,
  })
})

test('baseline receipt pins the two registrar sessions and logout', () => {
  assertReceipt('breg', baseline)
  assert.throws(() => assertReceipt('coordinator', baseline))
  assert.throws(() => assertReceipt('unknown', baseline))
  for (const [key, value] of Object.entries({
    distinctSubjects: false,
    separateContexts: false,
    assetSha256: { ...baseline.assetSha256, 'app.js': 'unverified' },
    formSubmissions: [200, 400],
    owningRecordReads: [200, 403],
    first: { ...baseline.first, staleCookie: 200 },
    second: { ...baseline.second, owningRead: 401 },
    noBrowserAuthorizationHeader: false,
  })) {
    assert.throws(() => assertReceipt('breg', { ...baseline, [key]: value }), key)
  }
})

test('the receipt command checks files when invoked through a symlink', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-receipt-'))
  try {
    const link = join(scratch, 'receipt.mjs')
    const report = join(scratch, 'report.json')
    symlinkSync(fileURLToPath(new URL('./receipt.mjs', import.meta.url)), link)
    writeFileSync(report, JSON.stringify(casework))
    assert.equal(spawnSync(process.execPath, [link, 'casework', report]).status, 0)
    writeFileSync(report, '{}')
    assert.equal(spawnSync(process.execPath, [link, 'casework', report]).status, 1)
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

const submission = {
  policy: { id: 'check' }, requesterReference: 'r',
  subject: { source: 'source', type: 'request', id: 's', version: '1', digest: 'sha256:' + 'a'.repeat(64) },
  context: { mode: 'submitted', snapshot: { field: 'value' } },
}
const decision = { type: 'answer', outcome: 'returned' }
const policy = { id: 'check', version: '2', digest: 'sha256:' + 'b'.repeat(64) }
const accepted = { requestId: 'q', policy, subject: submission.subject, submissionDigest: 'sha256:' + 'e'.repeat(64) }
const receipt = { policy, decision: decision.type, outcome: decision.outcome, decidedAt: '2026-01-01T00:00:00Z' }
const task = { taskId: 't', requestId: 'q', queue: 'checks', state: 'open', heldByCaller: false, revision: 3,
  requesterReference: submission.requesterReference, subject: submission.subject }
const reviewer = { issuer: 'issuer', subject: 'worker' }
const held = { ...task, state: { held: { holder: reviewer } },
  heldByCaller: true, revision: 4 }

function reviewScript() {
  const replies = structuredClone([
    { status: 200, body: held },
    { status: 200, body: { taskId: task.taskId, requestId: task.requestId, subject: task.subject,
      requesterReference: task.requesterReference, context: submission.context, policy,
      policyClosure: { identity: policy, purpose: decision.type, outcomes: [{ id: decision.outcome }] } } },
    { status: 204, body: null },
    { status: 200, body: { status: 'complete', items: [{ taskId: 't', requestId: 'q',
      queue: task.queue, requesterReference: task.requesterReference, decisionReceipt: structuredClone(receipt) }] } },
    { status: 200, body: { ...task, revision: 5, state: 'decided', decidedByCaller: true, decisionReceipt: receipt } },
  ])
  const calls = []
  const input = { task, submission, decision, reviewer, accepted }
  const send = async (path, options) => {
    const reply = replies[calls.length]
    calls.push({ path, ...options })
    if (reply instanceof Error) throw reply
    return reply
  }
  return { replies, calls, input, send, run: () => reviewSeededTask(send, input) }
}

test('the reviewer claims once and sends the authored answer under the held revision, then reads both receipts', async () => {
  const { calls, run } = reviewScript()
  assert.deepEqual(await run(), {
    claim: 200, context: 200, decision: 204, task: 200, ownDecisions: 200, sameReceipt: true,
  })
  assert.deepEqual(calls.map(call => [call.method ?? 'GET', call.path]), [
    ['POST', 'review-tasks/t/claim?accessProfile=staff'],
    ['GET', 'review-tasks/t/context?accessProfile=staff'],
    ['POST', 'review-tasks/t/decisions?accessProfile=staff'],
    ['GET', 'review-tasks/own-decisions?queue=checks&accessProfile=staff'],
    ['GET', 'review-tasks/t?accessProfile=staff'],
  ])
  assert.equal(calls[0].headers['If-Match'], '"3"')
  assert.equal(calls[2].headers['If-Match'], '"4"')
  assert.equal(calls[0].body, undefined)
  assert.deepEqual(JSON.parse(calls[2].body), { decision })
  const keys = calls.filter(c => c.method === 'POST').map(c => c.headers['Idempotency-Key'])
  assert.ok(keys.every(key => typeof key === 'string' && key.length > 0))
  assert.notEqual(keys[0], keys[1])
})

test('an incomplete claim or a mismatched protected context stops before decision', async () => {
  for (const [step, patch] of [
    [0, { requestId: 'other' }], [0, { heldByCaller: false }], [0, { revision: 3 }],
    [0, { state: { held: { holder: { ...reviewer, subject: 'other' } } } }],
    [1, { taskId: 'other' }], [1, { subject: { ...submission.subject, version: '2' } }],
    [1, { context: { mode: 'submitted', snapshot: {} } }], [1, { policy: { ...policy, version: '3' } }],
    [1, { policyClosure: { identity: policy, purpose: 'answer', outcomes: [] } }],
  ]) {
    const { replies, calls, run } = reviewScript()
    Object.assign(replies[step].body, patch)
    await assert.rejects(run)
    assert.equal(calls.length, step + 1)
  }
})

test('an uncertain decision or inconsistent retained evidence never causes another write or a passing receipt', async () => {
  for (const change of [
    r => { r[2] = new Error('answer lost') },
    r => { r[2].status = 409 },
    r => { r[4].body.decidedByCaller = false },
    r => { r[4].body.decisionReceipt.outcome = 'different' },
    r => { r[3].body.items = [] },
    r => { r[3].body.status = 'budget-exhausted' },
    r => { r[3].body.nextCursor = 'incomplete' },
    r => { r[3].body.items[0].requestId = 'different' },
    r => { r[3].body.items[0].decisionReceipt.decidedAt = '2026-01-02T00:00:00Z' },
    r => { r[3].body.items.push(r[3].body.items[0]) },
  ]) {
    const { replies, calls, run } = reviewScript()
    change(replies)
    await assert.rejects(run)
    assert.equal(calls.filter(c => c.method === 'POST').length, 2)
  }
})

test('Casework recovery drains the reply without returning it and uses only reads after reload', async t => {
  const origin = 'https://app.example.test'
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const diagnostic = t.mock.method(console, 'error', () => {})
  for (const fault of ['none', 'key', 'revision', 'body', 'refused', 'unfinished', 'duplicate',
    'reload', 'redirect', 'sign-in', 'subject', 'receipt', 'failed', 'failed-after-headers', 'stalled',
    'drain-failed', 'drain-stalled']) {
    const { input, replies, calls, send } = reviewScript()
    const page = new EventEmitter()
    const completion = Promise.withResolvers()
    let drains = 0
    let reloaded = false
    let posted
    let matches
    const response = Promise.withResolvers()
    page.waitForResponse = accept => { matches = accept; return response.promise }
    page.evaluate = async (fn, args) => assert.equal(await fn(args), undefined)
    page.url = () => origin + (fault === 'redirect' ? '/other/' : '/apply/')
    page.reload = async () => {
      assert.ok(posted)
      assert.equal(drains, 1, 'finish draining the empty reply before reload')
      reloaded = true
      if (fault === 'duplicate') page.emit('request', posted)
      return { status: () => fault === 'reload' ? 401 : 200 }
    }
    const sessionIdentity = async () => {
      assert.ok(reloaded)
      return { signIn: fault === 'sign-in' ? 'other' : 'registrar',
        claims: { sub: fault === 'subject' ? 'different' : reviewer.subject } }
    }
    const fetch = t.mock.method(globalThis, 'fetch', (route, options) => {
      assert.equal(route, '/casework/v1/review-tasks/t/decisions?accessProfile=staff')
      assert.equal(options.headers['Registry-Client'], 'page')
      assert.equal(options.method, 'POST')
      assert.equal(options.headers['If-Match'], '"4"')
      assert.deepEqual(JSON.parse(options.body), { decision })
      const headers = new Headers(options.headers)
      if (fault === 'key') headers.set('Idempotency-Key', 'other')
      if (fault === 'revision') headers.set('If-Match', '"3"')
      posted = { method: () => options.method, url: () => origin + route, headers: () => Object.fromEntries(headers),
        postData: () => fault === 'body' ? '{}' : options.body }
      page.emit('request', posted)
      calls.push({ path: route, ...options })
      const finished = async () => {
        if (fault === 'failed-after-headers') page.emit('requestfailed', posted)
        if (['failed', 'failed-after-headers', 'stalled'].includes(fault)) return completion.promise
        return fault === 'unfinished' ? new Error('no completion') : null
      }
      const observed = { request: () => posted, url: posted.url, status: () => fault === 'refused' ? 409 : 204, finished }
      assert.ok(matches(observed))
      if (fault === 'failed') page.emit('requestfailed', posted)
      else {
        response.resolve(observed)
        page.emit('requestfailed', { ...posted, method: () => 'GET' })
      }
      return {
        get status() { assert.fail('the page used the decision status') },
        async arrayBuffer() {
          if (fault === 'drain-failed') throw new Error('response interrupted')
          if (fault === 'drain-stalled') await completion.promise
          drains++
          return new ArrayBuffer(0)
        },
      }
    })
    if (fault === 'receipt') replies[3].body.items[0].decisionReceipt.decidedAt = '2026-02-01T00:00:00Z'
    const run = () => reviewAfterReload({ page, origin, sessionIdentity }, (path, options) => {
      if (calls.length >= 3) {
        assert.ok(reloaded)
        assert.equal(options?.method ?? 'GET', 'GET')
      }
      return send(path, options)
    }, input)
    try {
      if (fault === 'none') assert.deepEqual(await run(), casework.review)
      else if (fault === 'drain-failed') await assert.rejects(run, /response interrupted/)
      else if (['failed', 'failed-after-headers', 'stalled', 'drain-stalled'].includes(fault)) {
        const outcome = run().then(() => 'passed', error => error.message)
        await new Promise(resolve => setImmediate(resolve))
        const stalled = fault === 'stalled' || fault === 'drain-stalled'
        if (stalled) t.mock.timers.tick(15_000)
        const message = await Promise.race([outcome, new Promise(resolve => setImmediate(resolve, 'pending'))])
        const phase = fault === 'failed' || fault === 'drain-stalled' ? 'decision dispatch' : 'decision completion'
        assert.equal(message, stalled ? 'Timed out during ' + phase + '.' : 'Decision request failed.')
        assert.deepEqual(diagnostic.mock.calls.at(-1).arguments, ['Reference review stopped during ' + phase + '.'])
        completion.resolve(null)
        await new Promise(resolve => setImmediate(resolve))
        assert.equal(reloaded, false)
      } else await assert.rejects(run, undefined, fault)
      assert.equal(fetch.mock.callCount(), 1)
      assert.equal(calls.filter(c => c.method === 'POST').length, 2)
      if (!['none', 'receipt', 'duplicate'].includes(fault)) assert.equal(calls.length, 3)
      assert.equal(page.listenerCount('request'), 0)
      assert.equal(page.listenerCount('requestfailed'), 0)
    } finally {
      fetch.mock.restore()
    }
  }
})

test('Casework recovery stops on a stalled claim even if the held task arrives late', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const diagnostic = t.mock.method(console, 'error', () => {})
  const { input, calls, send } = reviewScript()
  const heldTask = Promise.withResolvers()
  const outcome = reviewSeededTask(async (...args) => {
    const result = await send(...args)
    if (calls.length === 1) await heldTask.promise
    return result
  }, input).then(() => 'passed', error => error.message)
  await new Promise(resolve => setImmediate(resolve))
  t.mock.timers.tick(15_000)
  const message = await Promise.race([outcome, new Promise(resolve => setImmediate(resolve, 'pending'))])
  assert.equal(message, 'Timed out during task claim.')
  assert.deepEqual(diagnostic.mock.calls[0].arguments, ['Reference review stopped during task claim.'])
  heldTask.resolve()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(calls.length, 1)
})

test('Casework recovery refuses an absent or unrelated discovery before reading a task', async () => {
  for (const change of [
    row => { row.taskId = 'another' }, row => { row.requestId = 'another' },
    row => { row.queue = 'another' }, row => { row.requesterReference = 'another' },
    row => { delete row.decisionReceipt },
  ]) {
    const { run, replies, calls } = reviewScript()
    change(replies[3].body.items[0])
    await assert.rejects(run)
    assert.equal(calls.length, 4)
    assert.equal(calls.filter(c => c.method === 'POST').length, 2)
  }
})

test('the producer must see the exact answered request and submission under the accepted policy', () => {
  const result = { ...accepted, resultId: '36fb840d-dc01-47ef-ab4a-c83f5db87341',
    status: 'answered', outcome: decision.outcome }
  checkReviewResult(accepted, result, decision)
  for (const patch of [
    { requestId: 'other' }, { resultId: undefined }, { status: 'expired' }, { outcome: 'other' },
    { subject: { ...submission.subject, version: '2' } }, { submissionDigest: 'sha256:' + 'c'.repeat(64) },
    { policy: { ...policy, digest: 'sha256:' + 'd'.repeat(64) } },
  ]) assert.throws(() => checkReviewResult(accepted, { ...result, ...patch }, decision))
})

test('Casework receipt pins both positive reads and product refusals', () => {
  assertReceipt('casework', casework)
  for (const [key, value] of Object.entries({
    reviewerSignIns: 2,
    authorizedAudiences: ['urn:example:business-register'],
    sameReviewerSubject: false,
    businessRead: 401,
    caseworkRead: 401,
    producerRead: 202,
    reviewerAdminRefusal: { status: 403, code: 'session.forbidden' },
    citizenCaseworkRefusal: { status: 403, code: 'session.forbidden' },
    noBrowserAuthorizationHeader: false,
  })) {
    assert.throws(() => assertReceipt('casework', { ...casework, [key]: value }), key)
  }
})

test('Casework receipt requires a claimed, checked and decided task and the same retained receipt', () => {
  assertReceipt('casework', casework)
  assert.throws(() => assertReceipt('casework', { ...casework, review: undefined }))
  for (const key of ['decisionPosts', 'recoveredAfterReload']) {
    const incomplete = structuredClone(casework)
    delete incomplete.review[key]
    assert.throws(() => assertReceipt('casework', incomplete))
  }
  for (const [key, value] of Object.entries({
    claim: 409, context: 403, decision: 200, task: 404, ownDecisions: 503, sameReceipt: 1, taskId: 'extra',
    recoveredAfterReload: 1, decisionPosts: '1',
  })) {
    assert.throws(() => assertReceipt('casework', {
      ...casework, review: { ...casework.review, [key]: value },
    }), key)
  }
})

test('a positive browser receipt requires complete edge evidence without Authorization', () => {
  const withEvidence = evidence => assertReceipt('breg', { ...baseline, browserAuthorization: evidence })
  for (const evidence of [
    undefined,
    { ...browserAuthorization, observedRequestIds: ['app-1', 'issuer-3'] },
    { ...browserAuthorization, observedRequestIds: ['app-1', 'issuer-1', 'app-1'] },
    { ...browserAuthorization, recordedRequests: [...browserAuthorization.recordedRequests, receiptRow('app-1')] },
    { ...browserAuthorization, recordedRequests: [receiptRow('app-1', { headerNames: ['authorization'] }), receiptRow('issuer-1')] },
    { ...browserAuthorization, recordedRequests: [...browserAuthorization.recordedRequests, receiptRow('app-2', { headerNames: ['authorization'] })] },
    ...[{ private: 'redaction canary' }, { route: 'sign-out' }, { method: 'POST' },
      { events: [] }, { upstreamHeaders: true }, { downstreamFinished: true }, { downstreamClosed: true }].map(fields => ({
      ...browserAuthorization, recordedRequests: [receiptRow('app-1', fields), receiptRow('issuer-1')],
    })),
  ]) assert.throws(() => withEvidence(evidence))
})

test('each edge ledger scope starts at one and has no sequence gaps', () => {
  for (const ids of [
    ['app-2', 'issuer-1'],
    ['app-1', 'issuer-2'],
    ['app-1', 'issuer-1', 'app-3'],
    ['app-1', 'issuer-1', 'issuer-3', 'issuer-2'],
  ]) {
    const evidence = { observedRequestIds: ids, recordedRequests: ids.map(id => receiptRow(id)) }
    assert.throws(() => assertReceipt('breg', { ...baseline, browserAuthorization: evidence }), {
      message: 'Browser edge record sequence is incomplete or out of order.',
    })
  }
})

test('the stopped edge ledger must agree with the browser receipt at final validation', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-final-edge-'))
  try {
    const report = join(scratch, 'report.json')
    const edgeLog = join(scratch, 'edge.jsonl')
    writeFileSync(report, JSON.stringify(baseline))
    const command = [fileURLToPath(new URL('./receipt.mjs', import.meta.url)), 'breg', report, edgeLog]
    const save = rows => writeFileSync(edgeLog, rows.map(({ id, headerNames }) => ledgerLine(id, { headerNames })).join(''))
    save(recordedRequests)
    assert.equal(spawnSync(process.execPath, command).status, 0)
    save([receiptRow('issuer-1'), receiptRow('app-1')])
    const reordered = spawnSync(process.execPath, command, { encoding: 'utf8' })
    assert.equal(reordered.status, 1)
    assert.match(reordered.stderr, /Browser edge records changed after browser finalization/)
    save([receiptRow('app-1')])
    const missing = spawnSync(process.execPath, command, { encoding: 'utf8' })
    assert.equal(missing.status, 1)
    assert.match(missing.stderr, /Browser request has a missing or duplicated edge record/)
    save([...recordedRequests, edgeRow('app-2', { headerNames: ['authorization'] })])
    const forbidden = spawnSync(process.execPath, command, { encoding: 'utf8' })
    assert.equal(forbidden.status, 1)
    assert.match(forbidden.stderr, /Authorization header present at the browser edge/)
    save([...recordedRequests, edgeRow('app-2')])
    const late = spawnSync(process.execPath, command, { encoding: 'utf8' })
    assert.equal(late.status, 1)
    assert.match(late.stderr, /Browser edge records changed after browser finalization/)
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('the stopped edge ledger validates private lifecycle events for both receipt profiles', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-final-edge-lifecycle-'))
  try {
    const report = join(scratch, 'report.json')
    const edgeLog = join(scratch, 'edge.jsonl')
    const requestRows = ledgerLine('app-1') + ledgerLine('issuer-1')
    const appHeaders = eventLine('app-1', 'upstreamHeaders')
    const appFinished = eventLine('app-1', 'downstreamFinished')
    const appClosed = eventLine('app-1', 'downstreamClosed')
    const issuerHeaders = eventLine('issuer-1', 'upstreamHeaders')
    const observed = requestRows + appHeaders + appFinished + appClosed + issuerHeaders
    const later = observed + eventLine('issuer-1', 'downstreamFinished') + eventLine('issuer-1', 'downstreamClosed')
    const closedBeforeHeaders = requestRows + appHeaders + appFinished + appClosed
      + eventLine('issuer-1', 'downstreamClosed') + issuerHeaders
    for (const [profile, receipt] of [['breg', baseline], ['casework', casework]]) {
      writeFileSync(report, JSON.stringify(receipt))
      const command = [fileURLToPath(new URL('./receipt.mjs', import.meta.url)), profile, report, edgeLog]
      for (const ledger of [observed, later, closedBeforeHeaders]) {
        writeFileSync(edgeLog, ledger)
        const result = spawnSync(process.execPath, command, { encoding: 'utf8' })
        assert.equal(result.status, 0, result.stderr)
      }
      for (const [invalid, ledger] of [
        ['missing prerequisite headers', requestRows + appFinished],
        ['duplicate close', observed + appClosed],
        ['event for an omitted row', observed + eventLine('issuer-2', 'downstreamClosed')],
        ['invalid route', ledgerLine('app-1', { route: 'synthetic-route-canary' }) + ledgerLine('issuer-1')],
        ['invalid method', ledgerLine('app-1', { method: 'synthetic-method-canary' }) + ledgerLine('issuer-1')],
      ]) {
        writeFileSync(edgeLog, ledger)
        const result = spawnSync(process.execPath, command, { encoding: 'utf8' })
        assert.equal(result.status, 1, `${profile} ledger with ${invalid}`)
        assert.match(result.stderr, /Browser edge records missing, incomplete, or invalid/u)
        assert.doesNotMatch(result.stderr, /canary/u)
      }
    }
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('browser authorization records match each observed request across both origins', async () => {
  const observed = new BrowserAuthorizationEvidence(10)
  const app = {}
  const issuer = {}
  observed.observe(app, 'app')
  observed.observe(issuer, 'issuer')
  observed.observeResponse(issuer, 'issuer-1')
  observed.observeResponse(app, 'app-1')
  await observed.waitForResponses()
  assert.deepEqual(observed.receipt(recordedRequests), browserAuthorization)
  const withUnmatchedRow = [...recordedRequests, edgeRow('app-2')]
  assert.deepEqual(observed.receipt(withUnmatchedRow), {
    ...browserAuthorization, recordedRequests: [...browserAuthorization.recordedRequests, receiptRow('app-2')],
  })
})

test('a successful browser receipt serializes exactly the existing authorization evidence', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-receipt-serialization-'))
  try {
    const path = join(scratch, 'record.jsonl')
    writeFileSync(path, ledgerLine('app-1', { route: 'signed-out', method: 'GET' })
      + ledgerLine('issuer-1', { route: 'flow-meta', method: 'GET' })
      + eventLine('app-1', 'upstreamHeaders') + eventLine('issuer-1', 'downstreamClosed')
      + eventLine('app-1', 'downstreamFinished') + eventLine('issuer-1', 'upstreamHeaders'))
    const observed = new BrowserAuthorizationEvidence(2)
    const frame = {}
    const app = {}
    const issuer = { frame: () => frame, resourceType: () => 'fetch' }
    observed.observe(app, 'app', browserStages.returnFromIssuer, '/session/signed-out', 'GET')
    observed.observe(issuer, 'issuer', browserStages.returnFromIssuer, '/flow/meta', 'GET')
    observed.observeLogoutCheckpoint(frame, logoutCheckpoints.signedOutRequest)
    observed.observeResponse(app, 'app-1')
    observed.observeResponse(issuer, 'issuer-1')

    const rows = await readBrowserAuthorizationRecords(path, 2)
    assert.equal(JSON.stringify(observed.receipt(rows)),
      '{"observedRequestIds":["app-1","issuer-1"],"recordedRequests":['
      + '{"id":"app-1","headerNames":[]},{"id":"issuer-1","headerNames":[]}]}')
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('an unresolved issuer logout document reports its redirect parent and unmatched edge totals', { timeout: 60_000 }, async () => {
  const observed = new BrowserAuthorizationEvidence(10)
  const app = {}
  const issuer = {
    resourceType: () => 'document',
    redirectedFrom: () => app,
    failure: () => ({ errorText: 'synthetic-request-error-canary' }),
  }
  observed.observe(app, 'app', browserStages.signOut, '/session/sign-out', 'POST')
  const logout = new URL('https://issuer.invalid/oauth2/logout?id_token_hint=synthetic-token-canary')
  observed.observe(issuer, 'issuer', browserStages.returnFromIssuer, logout.pathname, 'GET')
  observed.observeResponse(app, 'app-1')
  const rows = [...recordedRequests, edgeRow('issuer-2', {
    route: 'logout', method: 'GET', downstreamClosed: true,
  }), edgeRow('app-2')]
  await observed.waitForResponses(20)
  observed.observeRequestEnd(issuer, false)
  assert.throws(() => observed.receipt(rows), {
    message: 'request #2: no matching edge response marker before Chromium closed'
      + ' (scope=issuer, stage="return from the issuer to the signed-out page",'
      + ' route-class=logout, method=GET, resource-type=document, redirect-parent-ordinal=1,'
      + ' before close: response=pending request=pending, after close: response=pending request=failed)'
      + '\nUnmatched recorded edge rows: app=1 issuer=2.'
      + '\nedge issuer-1: route-class=other method=other upstream-headers=no downstream-finished=no downstream-closed=no'
      + '\nedge issuer-2: route-class=logout method=GET upstream-headers=no downstream-finished=no downstream-closed=yes'
      + '\nedge app-2: route-class=other method=other upstream-headers=no downstream-finished=no downstream-closed=no',
  })
})

test('an unresolved request leaves a row with duplicated markers unmatched', async () => {
  for (const duplicateScope of ['app', 'issuer']) {
    const observed = new BrowserAuthorizationEvidence(4)
    for (const [scope, id] of [
      [duplicateScope, 'app-1'], ['app', 'app-1'], ['issuer', 'issuer-1'], ['issuer', undefined],
    ]) {
      const request = {}
      observed.observe(request, scope)
      observed.observeResponse(request, id)
    }
    await observed.waitForResponses()
    assert.throws(() => observed.receipt(recordedRequests), error => {
      assert.match(error.message, /\nUnmatched recorded edge rows: app=1 issuer=0\.\nedge app-1:/u)
      return true
    })
  }
})

test('unmatched issuer metadata diagnostics distinguish close before and after upstream headers', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-unmatched-order-'))
  try {
    const path = join(scratch, 'record.jsonl')
    const observed = new BrowserAuthorizationEvidence(2)
    observed.observe({}, 'issuer', browserStages.returnFromIssuer, '/flow/meta', 'GET')
    for (const events of [
      ['downstreamClosed', 'upstreamHeaders'],
      ['upstreamHeaders', 'downstreamClosed'],
    ]) {
      writeFileSync(path, ledgerLine('issuer-1', { route: 'flow-meta', method: 'GET' })
        + events.map(event => eventLine('issuer-1', event)).join(''))
      const rows = await readBrowserAuthorizationRecords(path, 2)
      assert.throws(() => observed.receipt(rows), {
        message: 'request #1: no matching edge response marker before Chromium closed'
          + ' (scope=issuer, stage="return from the issuer to the signed-out page",'
          + ' route-class=flow-meta, method=GET, resource-type=other, redirect-parent-ordinal=none,'
          + ' before close: not observed, after close: response=pending request=pending)'
          + '\nUnmatched recorded edge rows: app=0 issuer=1.'
          + '\nedge issuer-1: route-class=flow-meta method=GET upstream-headers=yes downstream-finished=no downstream-closed=yes'
          + ` event-order=${events.join(',')}`,
      })
    }
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('issuer metadata diagnostics snapshot only the signing-out frame at each checkpoint', () => {
  const observed = new BrowserAuthorizationEvidence(4)
  const frame = {}
  const secondFrame = {}
  const request = { frame: () => frame, resourceType: () => 'fetch' }
  const otherFrame = { frame: () => secondFrame, resourceType: () => 'fetch' }
  const earlierRequest = { frame: () => frame, resourceType: () => 'fetch' }
  const lateRequest = { frame: () => frame, resourceType: () => 'fetch' }
  observed.observe(earlierRequest, 'issuer', browserStages.firstSignIn, '/flow/meta', 'GET')
  observed.observe(request, 'issuer', browserStages.returnFromIssuer, '/flow/meta', 'GET')
  observed.observe(otherFrame, 'issuer', browserStages.returnFromIssuer, '/flow/meta', 'GET')
  observed.observeLogoutCheckpoint(frame, logoutCheckpoints.callbackRequest)
  observed.observeLogoutCheckpoint(frame, logoutCheckpoints.signedOutRequest)
  observed.observe(lateRequest, 'issuer', browserStages.returnFromIssuer, '/flow/meta', 'GET')
  observed.observeRequestEnd(request, false)
  observed.observeLogoutCheckpoint(frame, logoutCheckpoints.signedOutCommit)

  assert.throws(() => observed.receipt(recordedRequests), error => {
    const lines = error.message.split('\n')
    assert.match(lines[1], /^request #2:/u)
    assert.ok(lines[1].includes('at issuer logout callback request: response=pending request=pending,'
      + ' at signed-out document request: response=pending request=pending,'
      + ' at signed-out document commit: response=pending request=failed'))
    assert.doesNotMatch(lines[0], /at .* request:|at .* commit:/u)
    assert.doesNotMatch(lines[2], /at .* request:|at .* commit:/u)
    assert.ok(lines[3].includes('at issuer logout callback request: not yet observed,'
      + ' at signed-out document request: not yet observed,'
      + ' at signed-out document commit: response=pending request=pending'))
    return true
  })
})

test('the logout gate waits only for already observed metadata from the signing-out frame', { timeout: 60_000 }, async () => {
  const observed = new BrowserAuthorizationEvidence(10)
  const frame = {}
  const metadata = (requestFrame, stage = browserStages.returnFromIssuer) => {
    const request = { frame: () => requestFrame, resourceType: () => 'fetch' }
    observed.observe(request, 'issuer', stage, '/flow/meta', 'GET')
    return request
  }
  metadata({}, browserStages.signOut)
  metadata(frame, browserStages.firstSignIn)
  await observed.waitForLogoutMetadata(frame, 0)

  const first = metadata(frame)
  const second = metadata(frame, browserStages.signOut)
  const waiting = observed.waitForLogoutMetadata(frame, 500)
  metadata(frame)
  observed.observeResponse(first, 'issuer-1')
  const stillWaiting = Symbol('still waiting')
  assert.equal(await Promise.race([waiting, new Promise(resolve => setImmediate(resolve, stillWaiting))]), stillWaiting)
  observed.observeResponse(second, 'issuer-2')
  await waiting
})

test('the logout gate refuses missing and invalid markers with a fixed diagnostic', { timeout: 60_000 }, async () => {
  const frame = {}
  const invalid = 'Browser issuer logout metadata has no valid edge response marker.'
  for (const marker of [undefined, 'synthetic-private-marker', 'app-1']) {
    const observed = new BrowserAuthorizationEvidence(2)
    const request = { frame: () => frame, resourceType: () => 'xhr' }
    observed.observe(request, 'issuer', browserStages.signOut, '/flow/meta', 'GET')
    const waiting = observed.waitForLogoutMetadata(frame, 500)
    observed.observeResponse(request, marker)
    await assert.rejects(waiting, { message: invalid })
    await assert.rejects(observed.waitForLogoutMetadata(frame, 0), { message: invalid })
  }

  const observed = new BrowserAuthorizationEvidence(2)
  const failed = { frame: () => frame, resourceType: () => 'fetch' }
  observed.observe(failed, 'issuer', browserStages.signOut, '/flow/meta', 'GET')
  const waiting = observed.waitForLogoutMetadata(frame, 500)
  observed.observeRequestEnd(failed, false)
  await assert.rejects(waiting, { message: invalid })
})

test('the logout marker observer detaches when its deadline expires', { timeout: 60_000 }, async () => {
  const frame = {}
  const observed = new BrowserAuthorizationEvidence(1)
  const request = { frame: () => frame, resourceType: () => 'fetch' }
  observed.observe(request, 'issuer', browserStages.signOut, '/flow/meta', 'GET')
  await assert.rejects(observed.waitForLogoutMetadata(frame, 0), {
    message: 'Browser issuer logout metadata edge response marker timed out.',
  })
  observed.observeResponse(request, 'issuer-1')
  await observed.waitForLogoutMetadata(frame, 0)
})

test('the one-use logout route continues unchanged and is removed even when the proof fails', async () => {
  const observed = new BrowserAuthorizationEvidence(1)
  const frame = {}
  const metadata = { frame: () => frame, resourceType: () => 'fetch' }
  observed.observe(metadata, 'issuer', browserStages.signOut, '/flow/meta', 'GET')
  observed.observeResponse(metadata, undefined)

  const callbackUrl = 'https://issuer.invalid/oauth2/logout/callback'
  let handler
  const calls = []
  const page = {
    mainFrame: () => frame,
    route: async (url, routeHandler) => {
      assert.equal(url, callbackUrl)
      handler = routeHandler
    },
    unroute: async (url, routeHandler) => {
      assert.equal(url, callbackUrl)
      assert.equal(routeHandler, handler)
      calls.push(['unroute'])
    },
  }
  const route = (method, requestFrame) => ({
    request: () => ({ method: () => method, frame: () => requestFrame }),
    fallback: async (...args) => { calls.push(['fallback', ...args]) },
    continue: async (...args) => { calls.push(['continue', ...args]) },
  })
  await assert.rejects(withIssuerLogoutCallback(page, callbackUrl, observed, async () => {
    await handler(route('GET', frame))
    await handler(route('POST', {}))
    await handler(route('POST', frame))
    await handler(route('POST', frame))
  }), { message: 'Browser issuer logout metadata has no valid edge response marker.' })
  assert.deepEqual(calls, [['fallback'], ['fallback'], ['continue'], ['fallback'], ['unroute']])
})

test('an unavailable request frame leaves the missing-marker refusal and successful receipt intact', () => {
  const observed = new BrowserAuthorizationEvidence(2)
  const frame = {}
  const app = {}
  const issuer = {
    resourceType: () => 'fetch',
    frame: () => { throw new Error('synthetic unavailable frame') },
  }
  observed.observe(app, 'app')
  observed.observeResponse(app, 'app-1')
  observed.observe(issuer, 'issuer', browserStages.returnFromIssuer, '/flow/meta', 'GET')
  observed.observeLogoutCheckpoint(frame, logoutCheckpoints.signedOutCommit)

  assert.throws(() => observed.receipt(recordedRequests), error => {
    assert.ok(error instanceof BrowserAuthorizationError)
    assert.match(error.message, /^request #2: no matching edge response marker before Chromium closed/u)
    assert.doesNotMatch(error.message, /at signed-out document commit|synthetic unavailable frame/u)
    return true
  })
  observed.observeResponse(issuer, 'issuer-1')
  assert.deepEqual(observed.receipt(recordedRequests), browserAuthorization)
})

test('a valid response marker delivered during Chromium shutdown completes the evidence', { timeout: 60_000 }, async () => {
  const observed = new BrowserAuthorizationEvidence(10)
  const app = {}
  const issuer = {}
  observed.observe(app, 'app')
  observed.observe(issuer, 'issuer')
  observed.observeResponse(app, 'app-1')
  await observed.waitForResponses(20)

  // Model delivery while awaiting browser.close(), before constructing the receipt.
  observed.observeResponse(issuer, 'issuer-1')
  observed.observeRequestEnd(issuer, true)
  assert.deepEqual(observed.receipt(recordedRequests), browserAuthorization)
  const forbidden = [...recordedRequests, edgeRow('issuer-2', { headerNames: ['authorization'] })]
  assert.throws(() => observed.receipt(forbidden), {
    message: 'issuer-2: Authorization header present at the browser edge',
  })
})

test('unresolved markers report only fixed request state', async () => {
  const observed = new BrowserAuthorizationEvidence(10)
  const wrongScope = { resourceType: () => 'document' }
  const malformed = { resourceType: () => 'image' }
  const other = { resourceType: () => 'synthetic-resource-type-canary' }
  const unmarked = { resourceType: () => 'fetch', redirectedFrom: () => ({}) }
  observed.observe(wrongScope, 'app', browserStages.signOut, '/session/sign-out', 'POST')
  observed.observe(malformed, 'issuer', 'synthetic-stage-canary', '/path-canary', 'synthetic-method-canary')
  observed.observe(other, 'https://origin-canary.invalid', undefined, '/oauth2/logout')
  observed.observe(unmarked, 'issuer', undefined, '/oauth2/authorize', 'GET')
  observed.observeResponse(wrongScope, 'issuer-1')
  observed.observeResponse(malformed, 'synthetic-header-value-canary')
  observed.observeResponse(other, 'app-1')
  observed.observeRequestEnd(wrongScope, true)
  await observed.waitForResponses(20)
  observed.observeResponse(unmarked, undefined)
  observed.observeRequestEnd(unmarked, true)
  assert.throws(() => observed.receipt(recordedRequests), {
    message: [
      'request #1: no matching edge response marker before Chromium closed'
        + ' (scope=app, stage="submit the first registrar sign-out form",'
        + ' route-class=sign-out, method=POST, resource-type=document, redirect-parent-ordinal=none,'
        + ' before close: response=wrong-scope-marker request=finished,'
        + ' after close: response=wrong-scope-marker request=finished)',
      'request #2: no matching edge response marker before Chromium closed'
        + ' (scope=issuer, stage="unknown", route-class=other, method=other, resource-type=image, redirect-parent-ordinal=none,'
        + ' before close: response=invalid-marker request=pending,'
        + ' after close: response=invalid-marker request=pending)',
      'request #3: no matching edge response marker before Chromium closed'
        + ' (scope=other, stage="unknown", route-class=other, method=other, resource-type=other, redirect-parent-ordinal=none,'
        + ' before close: response=wrong-scope-marker request=pending,'
        + ' after close: response=wrong-scope-marker request=pending)',
      'request #4: no matching edge response marker before Chromium closed'
        + ' (scope=issuer, stage="unknown", route-class=authorize, method=GET, resource-type=fetch, redirect-parent-ordinal=unobserved,'
        + ' before close: response=pending request=pending,'
        + ' after close: response=unmarked request=finished)',
      'Unmatched recorded edge rows: app=1 issuer=1.',
      'edge app-1: route-class=other method=other upstream-headers=no downstream-finished=no downstream-closed=no',
      'edge issuer-1: route-class=other method=other upstream-headers=no downstream-finished=no downstream-closed=no',
    ].join('\n'),
  })
  const invalidRows = [...recordedRequests, { id: 'synthetic-row-canary', headerNames: [] }]
  assert.throws(() => observed.receipt(invalidRows), error => {
    assert.match(error.message, /\nUnmatched recorded edge rows unavailable \(edge records failed validation\)\.$/u)
    assert.doesNotMatch(error.message, /canary/u)
    return true
  })
})

test('browser and edge diagnostics share the supported route and method classes', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-edge-classes-'))
  try {
    const path = join(scratch, 'record.jsonl')
    writeFileSync(path, '', { flag: 'wx', mode: 0o600 })
    const record = createBrowserHeaderRecorder(path)
    const cases = [
      ['issuer', '/flow/meta', 'GET', 'flow-meta', 'GET'],
      ['issuer', '/.well-known/openid-configuration', 'GET', 'discovery', 'GET'],
      ['issuer', '/oauth2/jwks', 'GET', 'jwks', 'GET'],
      ['issuer', '/flow/execute', 'POST', 'flow-execute', 'POST'],
      ['issuer', '/oauth2/auth/callback', 'POST', 'issuer-callback', 'POST'],
      ['issuer', '/i18n/languages/en-US/translations/resolve', 'GET', 'issuer-text', 'GET'],
      ['app', '/session/callback', 'GET', 'session-callback', 'GET'],
      ['app', '/flow/meta', 'HEAD', 'other', 'HEAD'],
      ['issuer', '/i18n/synthetic-path-canary', 'synthetic-method-canary', 'other', 'other'],
    ]
    for (const [scope, pathname, method, routeClass, methodBucket] of cases) {
      const observed = new BrowserAuthorizationEvidence(1)
      const request = { resourceType: () => 'fetch' }
      observed.observe(request, scope, browserStages.returnFromIssuer, pathname, method)
      observed.observeResponse(request, undefined)
      await observed.waitForResponses()
      record(scope, [], pathname + '?key=synthetic-query-canary', method)
      const rows = await readBrowserAuthorizationRecords(path, 10)
      assert.deepEqual(rows.at(-1), edgeRow(rows.at(-1).id, { route: routeClass, method: methodBucket }))
      assert.throws(() => observed.receipt(rows), error => {
        assert.ok(error.message.includes(`route-class=${routeClass}, method=${methodBucket}, resource-type=fetch`))
        assert.doesNotMatch(error.message, /canary/u)
        return true
      })
    }
    assert.doesNotMatch(readFileSync(path, 'utf8'), /canary/u)
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('unresolved marker diagnostics cap the ordinals and count the remaining requests', async () => {
  const observed = new BrowserAuthorizationEvidence(10)
  for (let index = 0; index < 6; index++) {
    const request = {}
    observed.observe(request, 'app')
    observed.observeResponse(request, undefined)
  }
  await observed.waitForResponses()
  const rows = [...recordedRequests, ...[2, 3, 4, 5].map(id => edgeRow(`issuer-${id}`))]
  assert.throws(() => observed.receipt(rows), {
    message: [1, 2, 3, 4].map(ordinal =>
      `request #${ordinal}: no matching edge response marker before Chromium closed`
        + ' (scope=app, stage="unknown", route-class=other, method=other, resource-type=other, redirect-parent-ordinal=none,'
        + ' before close: response=unmarked request=pending,'
        + ' after close: response=unmarked request=pending)',
    ).concat(
      '2 more unresolved browser requests', 'Unmatched recorded edge rows: app=1 issuer=5.',
      ...rows.slice(0, 4).map(({ id }) =>
        `edge ${id}: route-class=other method=other upstream-headers=no downstream-finished=no downstream-closed=no`),
      '2 more unmatched recorded edge rows.',
    ).join('\n'),
  })
})

test('the edge proof includes requests observed during the wait and finalization', { timeout: 60_000 }, async () => {
  const observed = new BrowserAuthorizationEvidence(10)
  const app = {}
  const issuer = {}
  const late = {}
  observed.observe(app, 'app')
  const checked = observed.waitForResponses(500)
  observed.observe(issuer, 'issuer')
  observed.observeResponse(app, 'app-1')
  setImmediate(() => observed.observeResponse(issuer, 'issuer-1'))
  await checked
  observed.observe(late, 'app', browserStages.closeChromium, '/session/signed-out', 'GET')
  assert.throws(() => observed.receipt(recordedRequests), {
    message: 'request #3: no matching edge response marker before Chromium closed'
      + ' (scope=app, stage="close Chromium", route-class=signed-out, method=GET, resource-type=other, redirect-parent-ordinal=none,'
      + ' before close: not observed, after close: response=pending request=pending)'
      + '\nUnmatched recorded edge rows: app=0 issuer=0.',
  })
})

test('absent or malformed private edge records cannot establish browser authorization', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-edge-record-'))
  try {
    const path = join(scratch, 'record.jsonl')
    for (const data of [undefined, '', '{"id":"redaction canary"}', 'malformed redaction canary\n']) {
      if (data !== undefined) writeFileSync(path, data)
      await assert.rejects(readBrowserAuthorizationRecords(path, 10), {
        message: 'Browser edge records missing, incomplete, or invalid.',
      })
    }
    writeFileSync(path, recordedRequests.map(({ id }) => ledgerLine(id)).join(''))
    assert.deepEqual(await readBrowserAuthorizationRecords(path, 10), recordedRequests)
    await assert.rejects(readBrowserAuthorizationRecords(path, 1))
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('the edge ledger retains interleaved request lifecycle events and refuses invalid updates', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-edge-lifecycle-'))
  try {
    const path = join(scratch, 'record.jsonl')
    writeFileSync(path, '', { flag: 'wx', mode: 0o600 })
    const record = createBrowserHeaderRecorder(path)
    const app = record('app', [], '/session/signed-out', 'GET')
    const issuer = record('issuer', [], '/flow/meta', 'GET')
    app.note('upstreamHeaders')
    issuer.note('downstreamClosed')
    app.note('downstreamFinished')
    app.note('downstreamClosed')
    issuer.note('upstreamHeaders')
    assert.deepEqual(await readBrowserAuthorizationRecords(path, 2), [
      edgeRow('app-1', { route: 'signed-out', method: 'GET', upstreamHeaders: true,
        downstreamFinished: true, downstreamClosed: true }),
      edgeRow('issuer-1', { route: 'flow-meta', method: 'GET', upstreamHeaders: true, downstreamClosed: true }),
    ])
    const closed = eventLine('app-1', 'downstreamClosed')
    for (const data of [
      closed + ledgerLine('app-1'),
      ledgerLine('app-1') + ledgerLine('app-1'),
      ledgerLine('app-1') + eventLine('app-2', 'downstreamClosed'),
      ledgerLine('app-1') + eventLine('app-1', 'downstreamFinished'),
      ledgerLine('app-1') + closed + closed,
      ledgerLine('app-1') + eventLine('app-1', 'synthetic-event-canary'),
      ledgerLine('app-1') + eventLine('app-1', 'downstreamClosed', { private: 'synthetic-row-canary' }),
      ledgerLine('app-1', { route: 'synthetic-route-canary' }),
    ]) {
      writeFileSync(path, data)
      await assert.rejects(readBrowserAuthorizationRecords(path, 2), {
        message: 'Browser edge records missing, incomplete, or invalid.',
      })
    }
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('a live ingress request carrying Authorization prevents a checked receipt', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-edge-header-'))
  const path = join(scratch, 'record.jsonl')
  writeFileSync(path, '', { flag: 'wx', mode: 0o600 })
  const record = createBrowserHeaderRecorder(path)
  const server = createServer((request, response) => {
    const { id } = record(request.url === '/issuer' ? 'issuer' : 'app', request.rawHeaders, request.url, request.method)
    response.setHeader(browserEvidenceHeader, id)
    response.end('Synthetic test response')
  })
  try {
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
    const origin = `http://127.0.0.1:${server.address().port}`
    const observedRequestIds = []
    for (const route of ['/app', '/issuer']) {
      const response = await fetch(origin + route)
      observedRequestIds.push(response.headers.get(browserEvidenceHeader))
      await response.text()
    }
    const readEvidence = async () => ({
      observedRequestIds, recordedRequests: browserAuthorizationReceiptRows(await readBrowserAuthorizationRecords(path, 10)),
    })
    assertReceipt('breg', { ...baseline, browserAuthorization: await readEvidence() })

    const forbidden = await fetch(origin + '/app', { headers: { Authorization: '' } })
    const forbiddenId = forbidden.headers.get(browserEvidenceHeader)
    await forbidden.text()
    const evidence = await readEvidence()
    assert.deepEqual(evidence.recordedRequests.at(-1), receiptRow(forbiddenId, { headerNames: ['authorization'] }))
    assert.throws(() => assertReceipt('breg', { ...baseline, browserAuthorization: evidence }), {
      message: `${forbiddenId}: Authorization header present at the browser edge`,
    })
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
    rmSync(scratch, { recursive: true })
  }
})

test('the edge recorder inspects raw field names without interpreting values', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-raw-headers-'))
  try {
    const path = join(scratch, 'record.jsonl')
    writeFileSync(path, '', { flag: 'wx', mode: 0o600 })
    const record = createBrowserHeaderRecorder(path)
    record('app', ['x-fixture', 'Authorization'])
    record('app', ['x-fixture', 'synthetic-only', 'aUtHoRiZaTiOn', ''])
    record('issuer', ['AUTHORIZATION', 'synthetic-only', 'Authorization', ''])
    assert.deepEqual(await readBrowserAuthorizationRecords(path, 10), [
      edgeRow('app-1'),
      edgeRow('app-2', { headerNames: ['authorization'] }),
      edgeRow('issuer-1', { headerNames: ['authorization'] }),
    ])
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

function makeCertificate(directory, name) {
  const key = join(directory, name + '.key')
  const cert = join(directory, name + '.crt')
  const openssl = spawnSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-noenc', '-days', '1',
    '-subj', '/CN=reference-fixture', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:identity.reference.test',
    '-keyout', key,
  ], { stdio: ['ignore', 'pipe', 'ignore'] })
  assert.equal(openssl.status, 0, 'Generate a disposable test certificate')
  const certificate = openssl.stdout
  writeFileSync(cert, certificate, { flag: 'wx' })
  return { key, cert, certificate }
}

function prepareEdgeTls(directory) {
  const local = makeCertificate(directory, 'local')
  for (const scope of ['app', 'issuer']) {
    const tls = join(directory, scope + '-tls')
    mkdirSync(tls)
    copyFileSync(local.key, join(tls, scope + '.key'))
    copyFileSync(local.cert, join(tls, scope + '.crt'))
  }
  mkdirSync(join(directory, 'trust'))
  copyFileSync(local.cert, join(directory, 'trust', 'https-ca.pem'))
  return local
}

test('HTTPS ingress records upstream headers and downstream finish and close for the same marker', { timeout: 60_000 }, async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-ingress-lifecycle-'))
  try {
    const { key, certificate } = prepareEdgeTls(scratch)
    const upstream = createHttpsServer({
      key: readFileSync(key), cert: certificate,
    }, (_, response) => {
      response.end('Synthetic fixture response')
    })
    await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
    try {
      const path = join(scratch, 'browser-authorization.jsonl')
      writeFileSync(path, '', { flag: 'wx', mode: 0o600 })
      const port = upstream.address().port
      const edge = await startBrowserEdge(scratch, [port, port], [0, 0], assert.fail)
      let id
      try {
        id = await new Promise((resolve, reject) => {
          const fail = () => reject(new Error('Synthetic ingress request failed.'))
          httpsGet({ hostname: '127.0.0.1', port: edge.servers[1].address().port,
            ca: certificate, path: '/flow/meta?key=synthetic-query-canary' }, response => {
            response.resume()
            response.on('end', () => resolve(response.headers[browserEvidenceHeader]))
            response.on('error', fail)
          }).on('error', fail)
        })
      } finally {
        await edge.close()
      }
      assert.equal(id, 'issuer-1')
      assert.deepEqual(await readBrowserAuthorizationRecords(path, 1), [
        edgeRow(id, { route: 'flow-meta', method: 'GET', upstreamHeaders: true,
          downstreamFinished: true, downstreamClosed: true }),
      ])
    } finally {
      upstream.closeAllConnections()
      await new Promise(resolve => upstream.close(resolve))
    }
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('issuer flow metadata exposes its edge marker while the upstream body is pending', { timeout: 60_000 }, async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-ingress-metadata-'))
  try {
    const { key, certificate } = prepareEdgeTls(scratch)
    const releaseBody = Promise.withResolvers()
    const upstream = createHttpsServer({ key: readFileSync(key), cert: certificate }, (_, response) => {
      response.writeHead(200, { 'Content-Type': 'application/json' })
      response.flushHeaders()
      void releaseBody.promise.then(() => response.end('{}'))
    })
    await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
    try {
      const path = join(scratch, 'browser-authorization.jsonl')
      writeFileSync(path, '', { flag: 'wx', mode: 0o600 })
      const port = upstream.address().port
      const edge = await startBrowserEdge(scratch, [port, port], [0, 0], assert.fail)
      let beforeBody
      try {
        const headers = new Promise((resolve, reject) => {
          httpsGet({ hostname: '127.0.0.1', port: edge.servers[1].address().port, ca: certificate,
            path: '/flow/meta?type=synthetic' }, resolve).on('error', reject)
        })
        let timer
        const deadline = new Promise(resolve => { timer = setTimeout(resolve, 1_000) })
        beforeBody = await Promise.race([headers, deadline]).finally(() => clearTimeout(timer))
        assert.deepEqual(await readBrowserAuthorizationRecords(path, 1), [
          edgeRow('issuer-1', { route: 'flow-meta', method: 'GET', upstreamHeaders: true }),
        ])
        releaseBody.resolve()
        const response = await headers
        assert.equal(response.statusCode, 200)
        assert.equal(response.headers[browserEvidenceHeader], 'issuer-1')
        let body = ''
        for await (const chunk of response) body += chunk
        assert.equal(body, '{}')
      } finally {
        releaseBody.resolve()
        await edge.close()
      }
      assert.deepEqual(await readBrowserAuthorizationRecords(path, 1), [
        edgeRow('issuer-1', { route: 'flow-meta', method: 'GET', upstreamHeaders: true,
          downstreamFinished: true, downstreamClosed: true }),
      ])
      assert.ok(beforeBody, 'Issuer marker did not arrive before the body was released.')
    } finally {
      upstream.closeAllConnections()
      await new Promise(resolve => upstream.close(resolve))
    }
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

const playwrightModule = process.env.REFERENCE_PLAYWRIGHT_MODULE
test('Chromium continues the issuer logout callback after delayed metadata headers', {
  skip: playwrightModule ? false : 'Set REFERENCE_PLAYWRIGHT_MODULE to run the Chromium ordering check.',
  timeout: 30_000,
}, async () => {
  const { chromium } = await import(pathToFileURL(playwrightModule))
  const scratch = mkdtempSync(join(tmpdir(), 'reference-logout-order-'))
  try {
    const { key, certificate } = prepareEdgeTls(scratch)
    const path = join(scratch, 'browser-authorization.jsonl')
    writeFileSync(path, '', { flag: 'wx', mode: 0o600 })
    const pending = new Map(['first', 'other'].map(name => [name, Promise.withResolvers()]))
    const callbacks = []
    let signedOutUrl
    const upstream = createHttpsServer({ key: readFileSync(key), cert: certificate }, (request, response) => {
      const { pathname, searchParams } = new URL(request.url, 'https://fixture.invalid')
      if (pathname === '/flow/meta') {
        const headers = pending.get(searchParams.get('page'))
        if (headers) {
          headers.resolve(response)
          return
        }
      }
      if (pathname === '/oauth2/logout/callback' && request.method === 'POST') {
        let body = ''
        request.setEncoding('utf8')
        request.on('data', chunk => { body += chunk })
        request.on('end', () => {
          callbacks.push(body)
          response.end(signedOutUrl)
        })
        return
      }
      response.setHeader('content-type', 'text/html')
      response.end(`<!doctype html><link rel="icon" href="data:,"><title>Logout fixture</title>
        <button id="sign-out">Sign out</button>
        <script>
          document.querySelector('#sign-out').onclick = async () => {
            const response = await fetch('/oauth2/logout/callback', { method: 'POST', body: 'first' });
            if (!response.ok) throw new Error('Fixture callback did not succeed.');
            window.location.assign(await response.text());
          };
        </script>`)
    })
    await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
    try {
      const port = upstream.address().port
      let edgeFailed = false
      const edge = await startBrowserEdge(scratch, [port, port], [0, 0], () => { edgeFailed = true })
      const observed = new BrowserAuthorizationEvidence(24)
      try {
        const [app, issuer] = edge.servers.map(server => `https://127.0.0.1:${server.address().port}`)
        signedOutUrl = app + '/session/signed-out'
        const callback = issuer + '/oauth2/logout/callback'
        const firstMetadataUrl = issuer + '/flow/meta?page=first'
        const otherMetadataUrl = issuer + '/flow/meta?page=other'
        const pin = createHash('sha256').update(new X509Certificate(certificate).publicKey
          .export({ type: 'spki', format: 'der' })).digest('base64')
        const browser = await chromium.launch({
          executablePath: process.env.REFERENCE_TEST_CHROMIUM,
          args: ['--no-proxy-server', '--ignore-certificate-errors-spki-list=' + pin],
        })
        try {
          const first = await browser.newPage()
          const other = await browser.newPage()
          let firstMarkerSeen = false
          let otherMarkerSeen = false
          for (const [page, name] of [[first, 'first'], [other, 'other']]) {
            page.setDefaultTimeout(8_000)
            const context = page.context()
            context.on('request', request => {
              const { origin, pathname } = new URL(request.url())
              observed.observe(request, origin === issuer ? 'issuer' : origin === app ? 'app' : undefined,
                browserStages.returnFromIssuer, pathname, request.method())
            })
            context.on('response', response => {
              const id = response.fromServiceWorker() ? undefined : response.headers()[browserEvidenceHeader]
              observed.observeResponse(response.request(), id)
              if (response.url() === firstMetadataUrl) firstMarkerSeen = /^issuer-[1-9][0-9]*$/u.test(id)
              if (response.url() === otherMetadataUrl) otherMarkerSeen = /^issuer-[1-9][0-9]*$/u.test(id)
            })
            context.on('requestfinished', request => observed.observeRequestEnd(request, true))
            context.on('requestfailed', request => observed.observeRequestEnd(request, false))
            await page.goto(issuer + '/logout-fixture')
            const metadataPath = '/flow/meta?page=' + name
            await Promise.all([
              page.waitForRequest(request => request.url() === issuer + metadataPath),
              page.evaluate(path => { window.metadata = fetch(path) }, metadataPath),
            ])
          }
          let timer
          const deadline = new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error('Fixture metadata did not reach the upstream.')), 8_000)
          })
          const [firstHeaders, otherHeaders] = await Promise.race([
            Promise.all([...pending.values()].map(item => item.promise)), deadline,
          ]).finally(() => clearTimeout(timer))
          const intercepted = Promise.withResolvers()
          const continuations = []
          let wrappedHandler
          const firstPage = {
            mainFrame: () => first.mainFrame(),
            route(url, handler) {
              wrappedHandler = route => {
                intercepted.resolve({ firstMarkerSeen, otherMarkerSeen })
                return handler({
                  request: () => route.request(),
                  fallback: (...args) => route.fallback(...args),
                  continue: (...args) => {
                    // Measure forwarding here, before the upstream can report its arrival.
                    continuations.push({ firstMarkerSeen, otherMarkerSeen, args })
                    return route.continue(...args)
                  },
                })
              }
              return first.route(url, wrappedHandler)
            },
            unroute: url => first.unroute(url, wrappedHandler),
          }
          await Promise.all([
            withIssuerLogoutCallback(firstPage, callback, observed, async () => {
              await Promise.all([first.waitForURL(signedOutUrl), first.getByRole('button', { name: 'Sign out' }).click()])
            }),
            (async () => {
              assert.deepEqual(await intercepted.promise, { firstMarkerSeen: false, otherMarkerSeen: false })
              const target = await other.evaluate(async () => {
                const response = await fetch('/oauth2/logout/callback', { method: 'POST', body: 'other' })
                if (!response.ok) throw new Error('Fixture callback did not succeed.')
                return response.text()
              })
              assert.equal(target, signedOutUrl)
              firstHeaders.end('{}')
            })(),
          ])
          // Keep the other context's metadata pending until the first has completed logout.
          assert.equal(otherHeaders.headersSent, false)
          otherHeaders.end('{}')
          assert.equal(await other.evaluate(async () => (await window.metadata).text()), '{}')
          assert.equal(otherMarkerSeen, true)
          assert.deepEqual(continuations, [{ firstMarkerSeen: true, otherMarkerSeen: false, args: [] }],
            'First-frame callback must continue unchanged after its own metadata marker while the other context is pending.')
          assert.deepEqual(callbacks.sort(), ['first', 'other'])
        } finally {
          await browser.close()
        }
      } finally {
        await edge.close()
      }
      assert.equal(edgeFailed || edge.failed, false, 'Fixture browser edge failed.')
      observed.receipt(await readBrowserAuthorizationRecords(path, 24))
    } finally {
      upstream.closeAllConnections()
      await new Promise(resolve => upstream.close(resolve))
    }
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('each HTTPS ingress uses a byte bound without truncating the header list', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-ingress-limits-'))
  try {
    prepareEdgeTls(scratch)
    const edge = await startBrowserEdge(scratch, [1, 2], [0, 0], assert.fail)
    try {
      for (const server of edge.servers) {
        assert.equal(server.maxHeadersCount, 0)
        assert.equal(server.maxHeaderSize, 16 * 1024)
      }
    } finally {
      await edge.close()
    }
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('a listener close callback error fails edge teardown', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-ingress-close-'))
  try {
    prepareEdgeTls(scratch)
    const edge = await startBrowserEdge(scratch, [1, 2], [0, 0], assert.fail)
    const [first, second] = edge.servers
    const close = first.close.bind(first)
    first.close = callback => close(() => callback(new Error('synthetic listener close error')))
    await assert.rejects(edge.close(), { message: 'Browser edge did not shut down cleanly.' })
    assert.equal(first.listening, false)
    assert.equal(second.listening, false)
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('upstream TLS refuses an untrusted fixture certificate under an inherited override', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-upstream-tls-'))
  try {
    const trusted = prepareEdgeTls(scratch)
    const untrusted = makeCertificate(scratch, 'untrusted')
    const module = new URL('./browser-edge.mjs', import.meta.url).href
    const script = `
      import assert from 'node:assert/strict'
      import { readFileSync } from 'node:fs'
      import { createServer, get } from 'node:https'
      import { startBrowserEdge } from ${JSON.stringify(module)}

      const [directory, trusted, key, cert] = process.argv.slice(2)
      let upstreamRequests = 0
      const upstream = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (_, response) => {
        upstreamRequests++
        response.end('Synthetic fixture response')
      })
      await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
      const port = upstream.address().port
      const failure = Promise.withResolvers()
      const edge = await startBrowserEdge(directory, [port, port], [0, 0], failure.resolve)
      try {
        const forwarded = await new Promise(resolve => {
          get({ hostname: '127.0.0.1', port: edge.servers[0].address().port,
            ca: readFileSync(trusted), rejectUnauthorized: true }, response => {
            response.resume()
            resolve(true)
          }).on('error', () => resolve(false))
        })
        assert.equal(forwarded, false, 'An untrusted upstream must not deliver a response')
        await failure.promise
        assert.equal(upstreamRequests, 0)
      } finally {
        await edge.close()
        upstream.closeAllConnections()
        await new Promise(resolve => upstream.close(resolve))
      }
    `
    const result = spawnSync(process.execPath, ['--input-type=module', '-', scratch, trusted.cert, untrusted.key, untrusted.cert], {
      input: script,
      env: { ...process.env, NODE_TLS_REJECT_UNAUTHORIZED: '0' },
      encoding: 'utf8',
      timeout: 10_000,
    })
    assert.equal(result.status, 0, result.stderr)
    assert.equal(result.stdout, '')
  } finally {
    rmSync(scratch, { recursive: true })
  }
})
