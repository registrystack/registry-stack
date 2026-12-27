// One signed call that reaches BReg and Casework, followed across the three audit logs, on a
// running Casework reference host. A registrar registers a business, then asks the
// open-business-review function to file it for review. The function reads the Record as the
// registrar and opens a Casework Review request as the service's intake role. It proves:
// - the call's registry-call-id is the callId of its admit and swaps in Session's journal and
//   the record.traceId of an entry in BReg's and in Casework's audit files;
// - Session let the call reach BReg only as the caller and Casework only as the intake role;
// - the identifier is a join key that grants nothing: a signed call that sends another call's
//   id as registry-call-id and traceparent gets a fresh id, and the old id gains no entry; a
//   call without a session that sends it is refused and journaled nowhere.
// It prints the counts it joined and the call id shape, never an entry.
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { json, referenceHost } from './reference-browser.mjs'
import { reviewFunction } from './stage-casework-preview.mjs'
import { callSwaps, journalRecords, traceJoin } from './trace-join.mjs'

const [config, passwords, appPort, issuerPort, ...composeArgs] = process.argv.slice(2)
const { Browser } = referenceHost({ config, appPort, issuerPort, composeArgs })
const route = '/api/functions/' + reviewFunction
const callIdShape = /^[0-9a-f]{32}$/u

const journals = () => Object.fromEntries(['session', 'breg', 'casework']
  .map(product => [product, readFileSync(join(config, product, 'audit/audit.jsonl'), 'utf8')]))
// The entries that carry the identifier: Session's admits and swaps by callId, and the
// products' entries by traceId. The call's own end record is written later, when Session lets
// the call go, so it is left out.
const carrying = callId => Object.fromEntries(Object.entries(journals()).map(([product, text]) => [product,
  journalRecords(text).filter(record => product === 'session'
    ? record?.callId === callId && record.action !== 'function-end'
    : record?.traceId === callId).length]))

// A journal entry can land after the answer, so retry briefly before naming the gap.
async function joined(callId) {
  for (const deadline = Date.now() + 60_000; ;) {
    try {
      const counts = traceJoin(callId, journals())
      assert.deepEqual(callSwaps(callId, journals().session), ['breg caller', 'casework service intake'],
        'The call must reach BReg as the registrar and Casework as the intake role, once each.')
      return counts
    } catch (error) {
      if (Date.now() >= deadline) throw error
      await new Promise(resolve => setTimeout(resolve, 100))
    }
  }
}

const registrar = new Browser()
await registrar.signIn('/apply/', 'reference-registrar', readFileSync(join(passwords, 'REGISTRAR_PASSWORD'), 'utf8').trim())

async function registered() {
  const answer = await registrar.app('/api/functions/register-business', {
    method: 'POST', headers: { 'Idempotency-Key': randomUUID() },
    body: { legalName: 'Synthetic business for the review trace', registrationNumber: 'TRACE-' + randomUUID().slice(0, 8) },
  })
  assert.equal(answer.status, 200, 'The registrar could not register a business.')
  return json(answer).recordId
}

async function review(recordId, headers = {}) {
  const answer = await registrar.app(route, { method: 'POST', body: { recordId }, headers })
  assert.equal(answer.status, 200, `The review function answered HTTP ${answer.status}.`)
  const body = json(answer)
  assert.equal(body.recordId, recordId)
  assert.match(body.requestId, /^\S+$/u, 'Casework returned no Review request.')
  const callId = answer.headers['registry-call-id']
  assert.match(callId, callIdShape, 'Session returned no call ID.')
  return callId
}

const callId = await review(await registered())
const first = await joined(callId)

// Another call's identifier, sent as the call id and as the trace context.
const forged = { 'registry-call-id': callId, traceparent: `00-${callId}-0000000000000001-01` }
const before = carrying(callId)
const replayed = await review(await registered(), forged)
assert.notEqual(replayed, callId, 'A caller-supplied call ID must not replace the one Session mints.')
const second = await joined(replayed)

const anonymous = await new Browser().app(route, { method: 'POST', body: { recordId: randomUUID() }, headers: forged })
assert.ok(anonymous.status === 401 || anonymous.status === 403,
  `A call without a session must be refused, got HTTP ${anonymous.status}.`)
assert.notEqual(anonymous.headers['registry-call-id'], callId, 'A refused call must not echo the supplied call ID.')
// Give any late entry the same time the join allows, then compare.
await new Promise(resolve => setTimeout(resolve, 1000))
assert.deepEqual(carrying(callId), before, 'Another call\'s ID gained an entry in some log.')

console.log(JSON.stringify({
  callIdShape: callIdShape.source, joined: first, swaps: callSwaps(callId, journals().session),
  suppliedId: { minted: 'fresh', joined: second, earlierIdEntries: 'unchanged' }, anonymous: anonymous.status,
}))
