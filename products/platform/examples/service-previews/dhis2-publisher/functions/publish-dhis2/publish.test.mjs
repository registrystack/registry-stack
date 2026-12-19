import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fakeContext, memoryStore } from '@registrystack/client/functions/testing'
import { bregDouble, dhis2Double, ids, key, origin, releaseHeader, testMapping, user } from './doubles.mjs'
import { maximumValuesPerPeriod } from './mapping.ts'
import { budget, publish } from './publish.ts'

// One publisher deployment: a BReg double, a DHIS2 double and one store that
// outlives each run, as the service store does.
function deployment({ dhis2 = dhis2Double(), mapping = testMapping(), baseUrl = origin, token = 'synthetic-token' } = {}) {
  const breg = bregDouble()
  const store = memoryStore()
  const logs = []
  const run = async ({ method = 'POST', caller = { kind: 'service', via: 'machine', role: 'dhis2-publisher', clientId: 'cron' } } = {}) => {
    const ctx = fakeContext('publish-dhis2', {
      caller, store, secrets: { 'dhis2-base-url': baseUrl, ...(token === null ? {} : { 'dhis2-token': token }) },
      asService: { births: breg.client },
      deadline: new Date(Date.now() + 300_000),
      log: Object.fromEntries(['debug', 'info', 'warn', 'error'].map(level => [level, line => logs.push(level + ' ' + line)])),
    })
    const response = await publish(new Request('https://functions.example.test/api/functions/publish-dhis2', { method }), ctx,
      { fetch: dhis2.fetch, mapping })
    return { status: response.status, body: response.status === 403 || response.status === 405 ? null : await response.json() }
  }
  return { breg, dhis2, store, logs, run }
}

const outcomes = body => body.periods.map(({ period, version, outcome, code }) => [period, version, outcome, ...(code ? [code] : [])])
const imports = dhis2 => dhis2.imports().map(({ query, body }) => {
  const search = new URLSearchParams(query)
  return [search.get('importStrategy'), search.get('dryRun'), body.dataValues.length]
})

test('a final release is checked, dry-run, imported with CREATE_AND_UPDATE and reconciled', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1, { cells: { 'north,female': 0, 'south,male': 'suppressed', 'central,male': 'not-applicable' } })
  const { status, body } = await run()
  assert.equal(status, 200)
  assert.equal(body.status, 'complete')
  assert.deepEqual(outcomes(body), [['2026-03', 1, 'delivered']])
  assert.deepEqual(imports(dhis2), [['CREATE_AND_UPDATE', 'true', 4], ['CREATE_AND_UPDATE', 'false', 4]])
  const sent = dhis2.imports()[1].body.dataValues
  assert.ok(sent.every(value => value.attributeOptionCombo === ids.aoc && value.period === '202603'))
  // A real zero is stored as zero; withheld cells are never sent as numbers.
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '0')
  assert.equal(dhis2.current(key('2026-03', 'south', 'male')), undefined)
  assert.equal(dhis2.current(key('2026-03', 'central', 'male')), undefined)
  assert.equal(dhis2.current(key('2026-03', 'north', 'male')), '10')
  // Totals are left for DHIS2 to add up.
  assert.ok(sent.every(value => value.categoryOptionCombo !== ids.total))
})

test('the placeholder digest reports drift even with no releases and sends nothing', async () => {
  const mapping = testMapping()
  mapping.source.definitionDigest = 'sha256:' + '0'.repeat(64)
  const { run, breg, dhis2 } = deployment({ mapping })
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.deepEqual(body, { status: 'attention', code: 'definition-drift', periods: [] })
  assert.deepEqual(breg.calls, [])
  assert.deepEqual(dhis2.requests, [])
})

test('an empty definition history cannot establish drift for a configured digest', async () => {
  const { run, dhis2 } = deployment()
  const { status, body } = await run()
  assert.equal(status, 200)
  assert.deepEqual(body, { status: 'complete', periods: [] })
  assert.deepEqual(dhis2.imports(), [])
})

test('a different active definition reports drift even when the mapped one is absent from history', async () => {
  const { breg, run, dhis2 } = deployment()
  breg.client.call = async operation => {
    assert.equal(operation, 'statistics.births.list-release-definitions')
    return { data: { definitions: [{ active: true, definitionDigest: 'sha256:' + 'f'.repeat(64) }] } }
  }
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.equal(body.code, 'definition-drift')
  assert.deepEqual(dhis2.imports(), [])
})

test('a failed definitions read reports uncertainty without deleting the delivered period', async () => {
  const { breg, run, dhis2 } = deployment()
  breg.release.publish('2026-03', 1)
  const call = breg.client.call
  breg.client.call = async (operation, values) => {
    if (operation === 'statistics.births.list-release-definitions') breg.release.unavailable()
    return call(operation, values)
  }
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.equal(body.code, 'release-list-unavailable')
  assert.deepEqual(outcomes(body), [['2026-03', 1, 'delivered']])
  assert.equal(stored(dhis2, '202603'), 6)
})

test('a duplicate run sends nothing and reads no released document again', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  await run()
  const reads = breg.calls.length
  const posts = dhis2.imports().length
  const second = await run()
  assert.equal(second.body.status, 'complete')
  assert.deepEqual(second.body.periods, [])
  assert.equal(dhis2.imports().length, posts)
  assert.deepEqual(breg.calls.slice(reads).map(([operation]) => operation), [
    'statistics.births.read-release-version', 'list-releases', 'statistics.births.list-release-definitions',
  ])
})

test('an outcome lost after sending is reconciled from DHIS2 before success is recorded', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  dhis2.crashAfterApply()
  const { body } = await run()
  assert.deepEqual(outcomes(body), [['2026-03', 1, 'delivered']])
  assert.equal(imports(dhis2).length, 2, 'the ambiguous import is not sent again')
})

test('a run that stopped after sending finishes from its pending receipt without importing again', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  // DHIS2 applies the values, then the connection fails and so does the reconciling read.
  dhis2.crashAfterApply()
  const fetch = dhis2.fetch
  let sent = false
  dhis2.fetch = async (input, init) => {
    const url = new URL(input)
    if (sent && (init?.method ?? 'GET') === 'GET' && url.pathname === '/api/dataValueSets') throw new TypeError('fetch failed')
    if (init?.method === 'POST' && url.searchParams.get('dryRun') === 'false') sent = true
    return fetch(input, init)
  }
  await assert.rejects(run(), { code: 'function.publish-unavailable' })
  dhis2.fetch = fetch
  const posts = dhis2.imports().length
  const { body } = await run()
  assert.deepEqual(outcomes(body), [['2026-03', 1, 'confirmed']])
  assert.equal(dhis2.imports().length, posts)
})

// DHIS2 applies the next real import, then the connection fails and so does the
// reconciling read, so the run stops with the values stored and unconfirmed.
function loseNextOutcome(dhis2) {
  const fetch = dhis2.fetch
  dhis2.crashAfterApply()
  let sent = false
  dhis2.fetch = async (input, init) => {
    const url = new URL(input)
    if (sent && (init?.method ?? 'GET') === 'GET' && url.pathname === '/api/dataValueSets') throw new TypeError('fetch failed')
    if (init?.method === 'POST' && url.searchParams.get('dryRun') === 'false') sent = true
    return fetch(input, init)
  }
  return () => { dhis2.fetch = fetch }
}

// The next real DELETE import fails before it reaches DHIS2.
function failNextDelete(dhis2) {
  const fetch = dhis2.fetch
  dhis2.fetch = async (input, init) => {
    const search = new URL(input).searchParams
    if (init?.method === 'POST' && search.get('importStrategy') === 'DELETE' && search.get('dryRun') === 'false') {
      dhis2.fetch = fetch
      throw new TypeError('fetch failed')
    }
    return fetch(input, init)
  }
}

const stored = (dhis2, period) => [...dhis2.values].filter(([k, value]) => k.includes('|' + period + '|') && !value.deleted).length
const prefix = ['births', origin, ids.dataSet, 'births-to-dhis2-1', ''].join('|')

test('a pending suppression finishes even when the cron cursor has passed the newer final', async () => {
  const { breg, dhis2, store, run } = deployment()
  const cell = key('2026-03', 'north', 'female')
  breg.release.publish('2026-03', 1)
  await run()
  breg.release.publish('2026-03', 2, { cells: { 'north,female': 'suppressed' } })
  failNextDelete(dhis2)
  assert.equal((await run()).status, 422)
  assert.equal(dhis2.current(cell), '10')
  breg.release.publish('2026-03', 3, { cells: { 'north,female': 'suppressed', 'north,male': 15 } })
  breg.release.publish('2026-02', 1)
  const { nextCursor } = await breg.client.statistics_births_list_releasesPage({ query: { limit: 3 } })
  assert.ok(nextCursor)
  await store.put('runs', 'progress', JSON.stringify({ cursor: nextCursor }), {})
  assert.deepEqual(outcomes((await run()).body), [['2026-03', 2, 'corrected'], ['2026-02', 1, 'delivered']])
  assert.equal(dhis2.current(cell), undefined)
  assert.deepEqual(outcomes((await run()).body), [['2026-03', 3, 'corrected']])
})

test('a pending withdrawal beats an older final in both the receipt recheck and the header scan', async () => {
  for (const skipRecheck of [false, true]) {
    const { breg, dhis2, store, run } = deployment()
    breg.release.publish('2026-03', 1)
    breg.release.publish('2026-03', 2, { cells: { 'north,female': 15 } })
    const restore = loseNextOutcome(dhis2)
    await assert.rejects(run(), { code: 'function.publish-unavailable' })
    restore()
    assert.equal(stored(dhis2, '202603'), 6)
    breg.release.withdraw('2026-03', 2)
    if (skipRecheck) await store.put('runs', 'recheck', JSON.stringify({ after: prefix + '2026-03' }), {})
    assert.deepEqual(outcomes((await run()).body), [['2026-03', 2, 'withdrawn']])
    assert.equal(stored(dhis2, '202603'), 0)
    assert.deepEqual(outcomes((await run()).body), [['2026-03', 1, 'older-than-delivered']])
    assert.deepEqual(imports(dhis2).slice(2), [['DELETE', 'true', 6], ['DELETE', 'false', 6]])
  }
})

test('a withdrawal over an unconfirmed delivery still removes the values that delivery stored', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  const restore = loseNextOutcome(dhis2)
  await assert.rejects(run(), { code: 'function.publish-unavailable' })
  restore()
  assert.equal(stored(dhis2, '202603'), 6)
  breg.release.withdraw('2026-03', 1)
  failNextDelete(dhis2)
  const second = await run()
  assert.deepEqual(outcomes(second.body).map(entry => entry.slice(0, 3)), [['2026-03', 1, 'attention']])
  assert.equal(stored(dhis2, '202603'), 6)
  const third = await run()
  assert.deepEqual(outcomes(third.body), [['2026-03', 1, 'withdrawn']])
  assert.equal(stored(dhis2, '202603'), 0)
})

test('a correction over an unconfirmed correction removes a value only the earlier one added', async () => {
  const { breg, dhis2, store, run } = deployment()
  const added = key('2026-03', 'south', 'female')
  breg.release.publish('2026-03', 1, { cells: { 'south,female': 'suppressed' } })
  await run()
  breg.release.publish('2026-03', 2)
  const restore = loseNextOutcome(dhis2)
  await assert.rejects(run(), { code: 'function.publish-unavailable' })
  restore()
  assert.equal(dhis2.current(added), '10')
  breg.release.publish('2026-03', 3, { cells: { 'south,female': 'suppressed' } })
  // This run's recheck window has moved past March, so the scan meets version 3
  // while version 2 is still pending.
  await store.put('runs', 'recheck', JSON.stringify({ after: prefix + '2026-03' }), {})
  failNextDelete(dhis2)
  const second = await run()
  assert.deepEqual(outcomes(second.body).map(entry => entry.slice(0, 3)), [['2026-03', 3, 'attention']])
  assert.equal(dhis2.current(added), '10')
  await run()
  assert.equal(dhis2.current(added), undefined)
  assert.equal(stored(dhis2, '202603'), 5)
})

test('a receipt holding three full value maps at the most values a period may deliver fits one store entry', () => {
  // The longest value a count can be is a 16-digit safe integer.
  const values = Object.fromEntries(Array.from({ length: maximumValuesPerPeriod }, (_, index) =>
    [[ids.element, '202603', 'Ou' + String(index).padStart(9, '0'), ids.female, ids.aoc].join('|'), String(Number.MAX_SAFE_INTEGER)]))
  const digest = 'sha256:' + '0'.repeat(64)
  const receipt = {
    period: '2026-03', version: Number.MAX_SAFE_INTEGER, contentDigest: digest, state: 'delivered', values,
    pending: { version: Number.MAX_SAFE_INTEGER, contentDigest: digest, action: 'deliver', values, carried: values },
  }
  assert.ok(new TextEncoder().encode(JSON.stringify(receipt)).length < 65_536)
})

test('a receipt too large for one store entry stops only its period', async () => {
  const { breg, dhis2, store, run } = deployment()
  // A receipt written when a period could deliver more values than it now may.
  const values = Object.fromEntries(Array.from({ length: 1000 }, (_, index) =>
    [[ids.element, '202603', 'Ou' + String(index).padStart(9, '0'), ids.female, ids.aoc].join('|'), '12345']))
  await store.put('receipts', prefix + '2026-03', JSON.stringify({
    period: '2026-03', version: 1, contentDigest: 'sha256:' + '0'.repeat(64), state: 'delivered', values,
  }), {})
  breg.release.publish('2026-03', 1)
  breg.release.publish('2026-03', 2)
  breg.release.publish('2026-04', 1)
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.deepEqual(outcomes(body), [['2026-04', 1, 'delivered'], ['2026-03', 2, 'attention', 'receipt-too-large']])
  assert.equal(stored(dhis2, '202603'), 0)
})

test('a partial conflict is a failure even when DHIS2 imported the rest, and the next run completes it', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  const blocked = key('2026-03', 'south', 'female')
  // The dry run is clean; the conflict appears only on the real import.
  const fetch = dhis2.fetch
  dhis2.fetch = async (input, init) => {
    if (init?.method === 'POST' && new URL(input).searchParams.get('dryRun') === 'false') dhis2.conflicting.add(blocked)
    return fetch(input, init)
  }
  const first = await run()
  assert.equal(first.status, 422)
  assert.deepEqual(outcomes(first.body), [['2026-03', 1, 'attention', 'import-refused']])
  assert.deepEqual(first.body.periods[0].codes, ['E7619'])
  assert.equal(dhis2.current(blocked), undefined)
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '10')
  dhis2.fetch = fetch
  dhis2.conflicting.clear()
  const second = await run()
  assert.deepEqual(outcomes(second.body), [['2026-03', 1, 'delivered']])
  assert.deepEqual(imports(dhis2).slice(-1), [['CREATE_AND_UPDATE', 'false', 1]], 'only the missing value is sent')
})

test('a locked period is refused at the dry run and nothing is written', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  dhis2.locked.add('202603')
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.deepEqual(outcomes(body), [['2026-03', 1, 'attention', 'dry-run-refused']])
  assert.deepEqual(body.periods[0].codes, ['E7641'])
  assert.deepEqual(imports(dhis2), [['CREATE_AND_UPDATE', 'true', 6]])
  assert.equal(dhis2.values.size, 0)
})

test('a data element that would discard a real zero stops the run before any write', async () => {
  const { breg, dhis2, run } = deployment({ dhis2: dhis2Double({ zeroIsSignificant: false }) })
  breg.release.publish('2026-03', 1, { cells: { 'north,female': 0 } })
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.equal(body.code, 'target-zero-storage')
  assert.deepEqual(dhis2.imports(), [])
})

test('a stale header never sends a version older than the one delivered', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  breg.release.publish('2026-03', 2, { cells: { 'north,female': 15 } })
  await run()
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '15')
  const posts = dhis2.imports().length
  // A replayed page from before version 2 existed.
  const page = breg.client.statistics_births_list_releasesPage
  breg.client.statistics_births_list_releasesPage = async (options, cursor) => {
    const answer = await page(options, cursor)
    return { ...answer, items: answer.items.filter(item => item.version === 1) }
  }
  const { body } = await run()
  assert.deepEqual(outcomes(body), [['2026-03', 1, 'older-than-delivered']])
  assert.equal(dhis2.imports().length, posts)
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '15')
})

test('a superseded final on a later page is never delivered to a period with no confirmed receipt', async t => {
  const saved = { ...budget }
  t.after(() => Object.assign(budget, saved))
  Object.assign(budget, { pageSize: 2, pages: 1 })
  const { breg, dhis2, run } = deployment()
  // BReg lists newest first: [2026-04 v1, 2026-03 v3] then [2026-03 v2, 2026-03 v1].
  breg.release.publish('2026-03', 1)
  breg.release.publish('2026-03', 2, { cells: { 'north,female': 15 } })
  breg.release.publish('2026-03', 3, { cells: { 'north,female': 20 } })
  breg.release.publish('2026-04', 1)
  // March is locked in DHIS2 for the first run, so its newest final is not
  // delivered there, yet the run passes the page.
  dhis2.locked.add('202603')
  const first = await run()
  assert.deepEqual(outcomes(first.body), [['2026-04', 1, 'delivered'], ['2026-03', 3, 'attention', 'dry-run-refused']])
  dhis2.locked.clear()
  const second = await run()
  assert.deepEqual(outcomes(second.body), [['2026-03', 2, 'superseded']])
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), undefined)
  const third = await run()
  assert.deepEqual(outcomes(third.body), [['2026-03', 3, 'delivered']])
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '20')
})

test('a value someone changed in DHIS2 stops a correction without overwriting or deleting', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  await run()
  dhis2.edit(key('2026-03', 'north', 'female'), '12')
  breg.release.publish('2026-03', 2, { cells: { 'north,female': 20, 'south,female': 'suppressed' } })
  const posts = dhis2.imports().length
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.deepEqual(outcomes(body), [['2026-03', 2, 'attention', 'ownership-uncertain']])
  assert.equal(dhis2.imports().length, posts)
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '12')
  assert.equal(dhis2.current(key('2026-03', 'south', 'female')), '10')
})

test('a value the publisher\'s account holds with no receipt is not claimed, even when it is the value wanted', async () => {
  const { breg, dhis2, run } = deployment()
  // As after the mapping revision changed: DHIS2 holds the value under the
  // publisher's account, and no receipt of this revision records it.
  dhis2.values.set(key('2026-03', 'north', 'female'), { value: '10', storedBy: user, deleted: false })
  breg.release.publish('2026-03', 1)
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.deepEqual(outcomes(body), [['2026-03', 1, 'attention', 'ownership-uncertain']])
  assert.deepEqual(dhis2.imports(), [])
})

// The rules for one cell, as the README states them: a value is the
// publisher's to change only while DHIS2 holds it as the publisher's account
// stored it and as a receipt records it, and any other stored value stops the
// period and stays. A pending receipt counts as a record. Each row sets what
// the release wants for north/female (a number, or null for a withheld cell),
// what DHIS2 holds there and under which account, and what the receipt
// records. The period's other cells are held as the receipt records them.
// Columns: wanted, stored, account, receipt, outcome, held after, sent.
const cellRows = [
  // Wanted, nothing stored.
  ['15', null, null, 'none', 'delivered', '15', true],
  ['15', null, null, 'records 10', 'corrected', '15', true],
  ['15', null, null, 'pending 15', 'delivered', '15', true],
  // Wanted, stored by the publisher's account.
  ['15', '15', 'publisher', 'records 15', 'in-place', '15', false],
  ['15', '10', 'publisher', 'records 10', 'corrected', '15', true],
  ['15', '15', 'publisher', 'pending 15', 'confirmed', '15', false],
  ['15', '15', 'publisher', 'none', 'ownership-uncertain', '15', false],
  ['15', '10', 'publisher', 'none', 'ownership-uncertain', '10', false],
  ['15', '15', 'publisher', 'records 10', 'ownership-uncertain', '15', false],
  ['15', '12', 'publisher', 'records 10', 'ownership-uncertain', '12', false],
  // Wanted, stored by someone else.
  ['15', '15', 'clerk', 'none', 'ownership-uncertain', '15', false],
  ['15', '10', 'clerk', 'none', 'ownership-uncertain', '10', false],
  ['15', '15', 'clerk', 'records 15', 'ownership-uncertain', '15', false],
  ['15', '10', 'clerk', 'records 10', 'ownership-uncertain', '10', false],
  ['15', '15', 'clerk', 'pending 15', 'ownership-uncertain', '15', false],
  // Withheld, nothing stored: nothing is deleted because a value is absent.
  [null, null, null, 'none', 'delivered', undefined, false],
  [null, null, null, 'records 10', 'in-place', undefined, false],
  // Withheld, stored by the publisher's account.
  [null, '10', 'publisher', 'records 10', 'corrected', undefined, true],
  [null, '12', 'publisher', 'records 10', 'ownership-uncertain', '12', false],
  [null, '10', 'publisher', 'none', 'ownership-uncertain', '10', false],
  // Withheld, stored by someone else.
  [null, '10', 'clerk', 'records 10', 'ownership-uncertain', '10', false],
  [null, '10', 'clerk', 'none', 'ownership-uncertain', '10', false],
]

test('each combination of wanted, stored, account and receipt for one cell has the README\'s outcome', async () => {
  const cell = key('2026-03', 'north', 'female')
  const others = ['north,male', 'south,female', 'south,male', 'central,female', 'central,male']
    .map(at => key('2026-03', ...at.split(',')))
  const prefix = ['births', origin, ids.dataSet, testMapping().revision, ''].join('|')
  for (const [wanted, stored, account, receipt, outcome, held, sent] of cellRows) {
    const row = JSON.stringify([wanted, stored, account, receipt])
    const { breg, dhis2, store, run } = deployment()
    const cells = { 'north,female': wanted === null ? 'suppressed' : Number(wanted) }
    const [kind, recorded] = receipt.split(' ')
    const values = Object.fromEntries([...others.map(at => [at, '10']), ...recorded ? [[cell, recorded]] : []])
    if (kind !== 'none') for (const at of others) dhis2.values.set(at, { value: '10', storedBy: user, deleted: false })
    if (stored !== null) dhis2.values.set(cell, { value: stored, storedBy: account === 'publisher' ? user : 'data-clerk', deleted: false })
    let version = 1
    if (kind === 'records') {
      // Version 1 is delivered and recorded; the row's release is version 2.
      breg.release.publish('2026-03', 1)
      breg.release.publish('2026-03', 2, { cells })
      version = 2
      await store.put('receipts', prefix + '2026-03', JSON.stringify({ period: '2026-03', version: 1,
        contentDigest: releaseHeader('2026-03', 1).contentDigest, state: 'delivered', values }), {})
    } else {
      breg.release.publish('2026-03', 1, { cells })
    }
    if (kind === 'pending') {
      // Recorded before a send whose outcome the run never learnt.
      await store.put('receipts', prefix + '2026-03', JSON.stringify({ period: '2026-03', version: 0, contentDigest: null,
        state: 'none', values: {}, pending: { version: 1, contentDigest: releaseHeader('2026-03', 1, { cells }).contentDigest,
          action: 'deliver', values } }), {})
    }
    const { body } = await run()
    const expected = ['ownership-uncertain'].includes(outcome) ? ['2026-03', version, 'attention', outcome] : ['2026-03', version, outcome]
    assert.deepEqual(outcomes(body), [expected], row)
    assert.equal(dhis2.current(cell), held, row)
    const real = dhis2.imports().filter(({ query }) => new URLSearchParams(query).get('dryRun') === 'false')
    const touched = real.some(({ body: values }) => values.dataValues.some(value =>
      [value.dataElement, value.period, value.orgUnit, value.categoryOptionCombo, value.attributeOptionCombo].join('|') === cell))
    assert.equal(touched, sent, row)
  }
})

test('a corrected final replaces owned values and removes a newly suppressed owned value by targeted DELETE', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  await run()
  breg.release.publish('2026-03', 2, { cells: { 'north,female': 20, 'south,female': 'suppressed' } })
  const before = dhis2.imports().length
  const { body } = await run()
  assert.deepEqual(outcomes(body), [['2026-03', 2, 'corrected']])
  assert.deepEqual(imports(dhis2).slice(before), [
    ['CREATE_AND_UPDATE', 'true', 1], ['DELETE', 'true', 1], ['CREATE_AND_UPDATE', 'false', 1], ['DELETE', 'false', 1],
  ])
  const deleted = dhis2.imports().at(-1).body.dataValues
  assert.deepEqual(deleted.map(value => [value.orgUnit, value.categoryOptionCombo, value.value]), [[ids.south, ids.female, undefined]])
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '20')
  assert.equal(dhis2.current(key('2026-03', 'south', 'female')), undefined)
  // DHIS2 keeps the soft-deleted value.
  assert.equal(dhis2.values.get(key('2026-03', 'south', 'female')).deleted, true)
})

test('an import of unknown outcome stops the period before the next import is sent', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  await run()
  breg.release.publish('2026-03', 2, { cells: { 'north,female': 20, 'south,female': 'suppressed' } })
  // DHIS2 applies the upsert, then its answer is lost.
  dhis2.crashAfterApply()
  const before = dhis2.imports().length
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.deepEqual(outcomes(body), [['2026-03', 2, 'attention', 'import-outcome-unknown']])
  assert.deepEqual(imports(dhis2).slice(before), [['CREATE_AND_UPDATE', 'true', 1], ['DELETE', 'true', 1], ['CREATE_AND_UPDATE', 'false', 1]])
  assert.equal(dhis2.current(key('2026-03', 'south', 'female')), '10')
  // The next run reads DHIS2 again and finishes the correction.
  const again = await run()
  assert.deepEqual(outcomes(again.body), [['2026-03', 2, 'corrected']])
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '20')
  assert.equal(dhis2.current(key('2026-03', 'south', 'female')), undefined)
})

test('a concurrent edit during the dry run or upsert prevents the next write', async () => {
  for (const duringDryRun of [true, false]) {
    const { breg, dhis2, run } = deployment()
    breg.release.publish('2026-03', 1)
    await run()
    breg.release.publish('2026-03', 2, { cells: { 'north,female': 20, 'south,female': 'suppressed' } })
    const edited = key('2026-03', duringDryRun ? 'north' : 'south', 'female')
    const send = dhis2.fetch
    dhis2.fetch = async (input, init) => {
      const response = await send(input, init)
      const query = new URL(input).searchParams
      if (query.get('importStrategy') === 'CREATE_AND_UPDATE' && query.get('dryRun') === String(duringDryRun)) {
        dhis2.edit(edited, '12')
      }
      return response
    }
    assert.deepEqual(outcomes((await run()).body), [['2026-03', 2, 'attention', 'ownership-uncertain']])
    assert.equal(dhis2.current(edited), '12')
    assert.equal(imports(dhis2).filter(([, dry]) => dry === 'false').length, duringDryRun ? 1 : 2)
  }
})

test('a newly suppressed cell someone changed is left in place and reported', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  await run()
  dhis2.edit(key('2026-03', 'south', 'female'), '11')
  breg.release.publish('2026-03', 2, { cells: { 'south,female': 'suppressed' } })
  const { body } = await run()
  assert.deepEqual(outcomes(body), [['2026-03', 2, 'attention', 'ownership-uncertain']])
  assert.equal(dhis2.current(key('2026-03', 'south', 'female')), '11')
})

test('a confirmed withdrawal removes only owned unchanged values and never restores an earlier final', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  breg.release.publish('2026-04', 1)
  await run()
  breg.release.publish('2026-03', 2, { cells: { 'north,female': 20 } })
  await run()
  breg.release.withdraw('2026-03', 2)
  breg.release.withdraw('2026-04', 1)
  dhis2.edit(key('2026-04', 'north', 'male'), '13')
  const { body } = await run()
  // March is removed; April holds a value someone changed, so it stops untouched.
  assert.deepEqual(outcomes(body), [['2026-03', 2, 'withdrawn'], ['2026-04', 1, 'attention', 'ownership-uncertain']])
  assert.equal([...dhis2.values].filter(([k, stored]) => k.includes('|202603|') && !stored.deleted).length, 0)
  assert.equal(dhis2.current(key('2026-04', 'north', 'female')), '10')
  assert.equal(dhis2.current(key('2026-04', 'north', 'male')), '13')
  const posts = dhis2.imports().length
  const again = await run()
  // Version 1 of March is still final, but it is never sent back automatically.
  assert.deepEqual(outcomes(again.body).filter(([period]) => period === '2026-03'), [['2026-03', 1, 'older-than-delivered']])
  assert.equal(dhis2.imports().length, posts)
})

test('a missing release, definition drift or an unavailable BReg never deletes', async () => {
  for (const change of ['lose', 'drift', 'unavailable']) {
    const { breg, dhis2, run } = deployment()
    breg.release.publish('2026-03', 1)
    await run()
    const posts = dhis2.imports().length
    if (change === 'lose') breg.release.lose('2026-03', 1)
    if (change === 'unavailable') breg.release.unavailable()
    if (change === 'drift') breg.release.publish('2026-03', 2, { cells: { 'north,male': 15 } })
    if (change === 'drift') {
      const call = breg.client.call
      breg.client.call = async (operation, values) => {
        const answer = await call(operation, values)
        if (answer.data.dataset) answer.data.dataset.definitionDigest = 'sha256:' + 'f'.repeat(64)
        return answer
      }
    }
    const { status, body } = await run()
    assert.equal(status, 422, change)
    const codes = body.periods.map(entry => entry.code).concat(body.code ?? [])
    assert.ok(codes.includes({ lose: 'release-state-uncertain', drift: 'definition-drift', unavailable: 'release-state-uncertain' }[change]), change)
    assert.equal(dhis2.imports().length, posts, change)
    assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '10', change)
  }
})

test('an overlapping run is refused while another holds the lease', async () => {
  const { breg, dhis2, store, run } = deployment()
  breg.release.publish('2026-03', 1)
  await store.put('runs', 'lease', JSON.stringify({ callId: 'other' }), { ifAbsent: true, ttlMs: 360_000 })
  const { status, body } = await run()
  assert.equal(status, 409)
  assert.equal(body.status, 'busy')
  assert.deepEqual(dhis2.requests, [])
  assert.deepEqual(breg.calls, [])
})

test('each run is bounded and resumes from its saved position', async () => {
  const { breg, dhis2, run } = deployment()
  const months = Array.from({ length: 15 }, (_, index) => '2025-' + String(index % 12 + 1).padStart(2, '0'))
    .map((month, index) => index < 12 ? month : '2026-' + String(index - 11).padStart(2, '0'))
  for (const month of months) breg.release.publish(month, 1)
  const first = await run()
  assert.equal(first.body.status, 'more')
  assert.equal(first.body.periods.length, 12)
  const second = await run()
  assert.equal(second.body.status, 'complete')
  // BReg lists the newest periods first, so the second run reaches the oldest.
  assert.deepEqual(second.body.periods.map(entry => entry.period), months.slice(0, 3).reverse())
  assert.equal(new Set(dhis2.imports().map(({ body }) => body.dataValues[0].period)).size, 15)
})

test('a saved position BReg no longer accepts restarts the scan once instead of stopping every run', async t => {
  const saved = { ...budget }
  t.after(() => Object.assign(budget, saved))
  Object.assign(budget, { pageSize: 2, pages: 1 })
  const { breg, dhis2, store, run } = deployment()
  for (const month of ['2026-01', '2026-02', '2026-03', '2026-04']) breg.release.publish(month, 1)
  const first = await run()
  assert.equal(first.body.status, 'more')
  const refused = JSON.parse((await store.get('runs', 'progress')).value).cursor
  assert.equal(typeof refused, 'string')
  // The saved cursor expires, or the package changes, before the next run.
  breg.release.expireCursors()
  Object.assign(budget, { pages: 2 })
  const calls = breg.calls.length
  const { status, body } = await run()
  assert.equal(status, 200)
  assert.equal(body.status, 'complete')
  assert.deepEqual(outcomes(body), [['2026-02', 1, 'delivered'], ['2026-01', 1, 'delivered']])
  const lists = breg.calls.slice(calls).filter(([operation]) => operation === 'list-releases').map(([, , cursor]) => cursor)
  assert.equal(lists[0], refused)
  assert.equal(lists[1], null)
  assert.equal(lists.length, 3)
  assert.notEqual(JSON.parse((await store.get('runs', 'progress')).value).cursor, refused)
  // Receipts keep the restarted page from delivering a period again.
  assert.equal(dhis2.imports().length, 8)
})

test('periods that report every run without sending do not hold the scan', async () => {
  const { breg, dhis2, run } = deployment()
  // Thirteen months DHIS2 has locked, newer than the one month it accepts.
  const locked = Array.from({ length: 13 }, (_, index) => new Date(Date.UTC(2025, 1 + index, 1)).toISOString().slice(0, 7))
  for (const month of ['2025-01', ...locked]) breg.release.publish(month, 1)
  for (const month of locked) dhis2.locked.add(month.replace('-', ''))
  for (const attempt of [1, 2]) {
    const { status, body } = await run()
    assert.equal(status, 422, String(attempt))
    assert.equal(body.periods.filter(entry => entry.code === 'dry-run-refused').length, 13, String(attempt))
  }
  assert.equal(dhis2.current(key('2025-01', 'north', 'female')), '10')
})

test('a pending older send cannot delay or overwrite the newest correction', async () => {
  const { breg, dhis2, run } = deployment()
  breg.release.publish('2026-03', 1)
  const restore = loseNextOutcome(dhis2)
  await assert.rejects(run(), { code: 'function.publish-unavailable' })
  restore()
  breg.release.publish('2026-03', 2, { cells: { 'north,female': 30 } })
  assert.deepEqual(outcomes((await run()).body), [['2026-03', 1, 'confirmed'], ['2026-03', 2, 'corrected']])
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '30')
})

test('only an admitted inline webhook can wake a scan and unfinished work is not acknowledged', async () => {
  const { breg, dhis2, store } = deployment()
  const wake = async (webhook, timeLeft = 300_000) => {
    const ctx = fakeContext('publish-dhis2', {
      caller: { kind: 'service', via: 'webhook', role: null, clientId: 'webhook' }, webhook,
      store, secrets: { 'dhis2-base-url': origin, 'dhis2-token': 'synthetic-token' },
      asService: { births: breg.client }, timeLeft: () => timeLeft,
    })
    return publish(new Request('https://functions.example.test/', { method: 'POST' }), ctx, { fetch: dhis2.fetch, mapping: testMapping() })
  }
  const verified = { eventId: 'test', delivery: 'inline', receivedAt: new Date() }
  breg.release.publish('2026-02', 1)
  assert.equal((await wake(undefined)).status, 403)
  assert.deepEqual(breg.calls, [])
  assert.equal((await wake(verified, 1000)).status, 503)
  assert.equal(dhis2.values.size, 0)
  assert.equal((await wake(verified)).status, 204)
  assert.equal(dhis2.values.size, 6)
})

test('the destination must be the mapped recipient and only a machine caller may run without verified webhook context', async () => {
  const elsewhere = deployment({ baseUrl: 'https://dhis2.elsewhere.example' })
  elsewhere.breg.release.publish('2026-03', 1)
  const refused = await elsewhere.run()
  assert.equal(refused.status, 422)
  assert.equal(refused.body.code, 'destination-not-approved')
  assert.deepEqual(elsewhere.dhis2.requests, [])
  const { run, dhis2 } = deployment()
  const person = { kind: 'person', via: 'page', person: { issuer: 'https://id.example', subject: 's', signInKind: 'x', claims: {} } }
  assert.equal((await run({ caller: person })).status, 403)
  assert.equal((await run({ method: 'GET' })).status, 405)
  assert.deepEqual(dhis2.requests, [])
})

test('a missing DHIS2 token needs the owner and sends nothing', async () => {
  const { breg, dhis2, run } = deployment({ token: null })
  breg.release.publish('2026-03', 1)
  const { status, body } = await run()
  assert.equal(status, 422)
  assert.deepEqual(body, { status: 'attention', code: 'destination-credential', periods: [] })
  assert.deepEqual(dhis2.requests, [])
  // The lease is released, so the next run is not refused as overlapping.
  assert.equal((await run()).status, 422)
})

test('logs and answers name periods and codes, never statistical values', async () => {
  const { breg, dhis2, logs, run } = deployment()
  // Distinctive values that must not leave the run.
  breg.release.publish('2026-03', 1, { cells: { 'north,female': 4317, 'north,male': 9821 } })
  const blocked = key('2026-03', 'south', 'female')
  dhis2.conflicting.add(blocked)
  const first = await run()
  dhis2.conflicting.clear()
  breg.release.publish('2026-03', 2, { cells: { 'north,female': 5555 } })
  const second = await run()
  const text = JSON.stringify([logs, first.body, second.body])
  assert.doesNotMatch(text, /4317|9821|5555|synthetic conflict|upstream-canary|synthetic-token/u)
  assert.ok(logs.some(line => /^warn publish-dhis2 period=2026-03 version=1 outcome=attention code=dry-run-refused conflicts=E7619$/u.test(line)))
})
