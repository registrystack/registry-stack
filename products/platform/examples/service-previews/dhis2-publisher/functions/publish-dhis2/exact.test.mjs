import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fakeContext, memoryStore } from '@registrystack/client/functions/testing'
import { dhis2Double, key, origin, exactDocument, exactApproval, testMapping } from './doubles.mjs'
import { publishExact } from './exact.ts'

const month = '2026-03'
const today = new Date().toISOString().slice(0, 10)
const cell = key(month, 'north', 'female')
const caller = { kind: 'service', via: 'machine', role: 'dhis2-exact', clientId: 'approved-scheduler' }

function deployment() {
  const store = memoryStore()
  const dhis2 = dhis2Double()
  const calls = []
  const logs = []
  const mapping = testMapping()
  mapping.revision = 'restricted-1'
  mapping.disclosure = { method: 'restricted-exact' }
  const approval = exactApproval()
  const document = exactDocument()
  async function run(identity = caller) {
    const ctx = fakeContext('publish-dhis2', {
      caller: identity, store, secrets: { 'exact-base-url': origin, 'exact-token': 'synthetic-token' },
      log: Object.fromEntries(['info', 'warn', 'error'].map(name => [name, line => logs.push(line)])),
      asService: { births: { async call(operation, options) {
        calls.push([operation, options.query])
        return { data: structuredClone(document) }
      } } },
    })
    const response = await publishExact(new Request('https://functions.example.test/', { method: 'POST' }), ctx,
      { mapping, approval, fetch: dhis2.fetch })
    return { status: response.status, body: await response.text() }
  }
  return { store, dhis2, calls, logs, mapping, approval, document, run }
}

test('the exact configuration refuses a release identity, webhook, and incomplete authority before any read', async () => {
  const { run, calls, dhis2, approval } = deployment()
  for (const identity of [{ ...caller, role: 'dhis2-publisher' }, { ...caller, via: 'webhook' }]) {
    assert.equal((await run(identity)).status, 403)
  }
  for (const key of Object.keys(approval)) {
    const saved = approval[key]
    delete approval[key]
    assert.equal((await run()).status, 422, key)
    approval[key] = saved
  }
  for (const [field, invalid] of Object.entries({ batch: 0, period: today.slice(0, 7), retainUntil: today,
    evaluatedAt: '2026-04-02', scope: 'other', smallCells: 'unreviewed', agreement: '', approvedBy: '',
    correction: 'always', revocation: 'delete-all' })) {
    const saved = approval[field]
    approval[field] = invalid
    assert.equal((await run()).status, 422, field)
    approval[field] = saved
  }
  assert.deepEqual(calls, [])
  assert.deepEqual(dhis2.requests, [])
})

test('a placeholder definition cannot authorise an exact read', async () => {
  const { mapping, run, calls, dhis2 } = deployment()
  mapping.source.definitionDigest = 'sha256:' + '0'.repeat(64)
  assert.equal((await run()).status, 422)
  assert.deepEqual(calls, [])
  assert.deepEqual(dhis2.requests, [])
})

test('a refused dry run still pins the approved computation', async () => {
  const { document, run, dhis2 } = deployment()
  dhis2.locked.add('202603')
  assert.match((await run()).body, /dry-run-refused/u)
  dhis2.locked.clear()
  Object.assign(document, exactDocument(2))
  assert.match((await run()).body, /exact-batch-changed/u)
  assert.equal(dhis2.imports().length, 1)
  assert.equal(dhis2.current(cell), undefined)
})

test('a disputed revocation blocks delivery even when removal could not finish', async () => {
  const { run, approval, calls, dhis2 } = deployment()
  assert.equal((await run()).status, 200)
  dhis2.edit(cell, '7')
  approval.action = 'revoke'
  assert.match((await run()).body, /ownership-uncertain/u)
  approval.action = 'deliver'
  approval.batch++
  assert.equal((await run()).status, 422)
  assert.equal(calls.length, 1)
  assert.equal(dhis2.current(cell), '7')
})

test('revoking a batch refused at dry run needs no destination and blocks replay', async () => {
  const { store, run, dhis2, approval, calls } = deployment()
  dhis2.locked.add('202603')
  assert.match((await run()).body, /dry-run-refused/u)
  const requests = dhis2.requests.length
  approval.action = 'revoke'
  assert.equal((await run()).status, 200)
  const marker = await store.get('runs', 'exact|' + month)
  assert.deepEqual(JSON.parse(marker.value), { state: 'revoked', batch: 1 })
  assert.equal(marker.expiresAt, undefined)
  approval.action = 'deliver'
  assert.match((await run()).body, /exact-revoked/u)
  assert.equal(dhis2.requests.length, requests)
  assert.equal(calls.length, 1)
})

test('an approved patch upgrade permits correction and revocation without changing the recipient', async () => {
  const { mapping, run, approval, document, dhis2 } = deployment()
  assert.equal((await run()).status, 200)
  const fetch = dhis2.fetch
  let version = '2.42.7.2'
  dhis2.fetch = (input, init) => new URL(input).pathname === '/api/system/info'
    ? Response.json({ version }) : fetch(input, init)
  approval.batch++
  Object.assign(document, exactDocument(2))
  assert.match((await run()).body, /target-version/u)
  mapping.recipient.version = version
  assert.equal((await run()).status, 200)
  assert.equal(dhis2.current(cell), '2')
  approval.action = 'revoke'
  version = '2.42.7.3'
  mapping.recipient.version = version
  const original = mapping.recipient.dataSet
  mapping.recipient.dataSet = 'AnotherSet1'
  assert.match((await run()).body, /exact-batch/u)
  mapping.recipient.dataSet = original
  assert.equal((await run()).status, 200)
  assert.equal(dhis2.current(cell), undefined)
})

test('an exact read must bind the dataset, scope, evaluation day and one ended month without rounding', async () => {
  for (const change of [
    doc => { doc.dataset.definitionDigest = 'sha256:' + 'f'.repeat(64) },
    doc => { doc.dataset.id = 'elsewhere' }, doc => { doc.exact.accessProfile = 'births-release-reader' },
    doc => { doc.exact.evaluatedAt = '2025-01-01' }, doc => { doc.periods[0].ended = false },
    doc => { doc.periods[0].code = '2026-02' }, doc => { doc.periods.push(doc.periods[0]) },
    doc => { doc.release = {} }, doc => { doc.selection = {} },
    doc => { doc.tables[0].cells[0].status = 'rounded' },
  ]) {
    const { document, run, dhis2 } = deployment()
    change(document)
    assert.equal((await run()).status, 422)
    assert.deepEqual(dhis2.imports(), [])
  }
})

test('a mutable read cannot change a batch, corrections are explicit, and revocation survives replay', async () => {
  const { store, dhis2, calls, logs, approval, mapping, document, run } = deployment()
  assert.equal((await run()).status, 200)
  assert.deepEqual(calls, [['statistics.births.read-exact', { from: month, to: month }]])
  assert.equal(dhis2.current(cell), '1')
  const receipts = await store.list('receipts', { limit: 10 })
  // The host stores a millisecond timestamp. Its function binding wraps it in a Date.
  assert.ok(Math.abs(receipts.entries[0].expiresAt - Date.parse(approval.retainUntil)) < 1000)
  assert.equal((await run()).status, 200)
  assert.equal(dhis2.imports().length, 2)
  Object.assign(document, exactDocument(2))
  assert.equal((await run()).status, 422)
  assert.equal(dhis2.current(cell), '1')
  approval.batch = 2
  mapping.revision = 'other'
  assert.equal((await run()).status, 422)
  mapping.revision = 'restricted-1'
  assert.equal((await run()).status, 200)
  assert.equal(dhis2.current(cell), '2')
  approval.batch = 1
  assert.equal((await run()).status, 422)
  approval.batch = 2
  approval.action = 'revoke'
  const reads = calls.length
  assert.equal((await run()).status, 200)
  assert.equal(calls.length, reads)
  assert.equal(dhis2.current(cell), undefined)
  assert.equal((await run()).status, 200)
  approval.action = 'deliver'
  assert.equal((await run()).status, 422)
  const state = JSON.stringify(await Promise.all(['runs', 'receipts'].map(name => store.list(name, { limit: 10 }))))
  assert.ok(!state.includes('sha256:') && !state.includes('BrthLive001'))
  assert.ok(!JSON.stringify(logs).includes('synthetic-agreement'))
})
