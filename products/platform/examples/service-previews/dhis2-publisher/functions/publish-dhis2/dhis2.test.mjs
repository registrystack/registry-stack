import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkTarget, Dhis2Client, parseImportSummary } from './dhis2.ts'
import { checkMapping } from './mapping.ts'
import { dhis2Double, ids, key, origin, testMapping } from './doubles.mjs'

const summary = (status, importCount, conflicts = []) => ({ responseType: 'ImportSummary', status, importCount, conflicts })
const counts = (imported, updated = 0, ignored = 0, deleted = 0) => ({ imported, updated, ignored, deleted })

test('an import succeeds only with status SUCCESS, no conflict and nothing ignored', () => {
  // DHIS2 2.38 and later wrap the summary in a web message; older versions send it bare.
  assert.deepEqual(parseImportSummary(200, { httpStatusCode: 200, status: 'OK', response: summary('SUCCESS', counts(2, 1)) }),
    { kind: 'success', imported: 2, updated: 1, deleted: 0, ignored: 0, conflicts: 0 })
  assert.equal(parseImportSummary(200, summary('SUCCESS', counts(1))).kind, 'success')
  // Ignored values and conflicts are failures even on HTTP 200.
  assert.deepEqual(parseImportSummary(200, { response: summary('SUCCESS', counts(1, 0, 1)) }),
    { kind: 'refused', imported: 1, updated: 0, deleted: 0, ignored: 1, conflicts: 0, codes: [] })
  assert.deepEqual(parseImportSummary(200, summary('WARNING', counts(1, 0, 1), [{ object: 'x', value: '42', errorCode: 'E7641' }])),
    { kind: 'refused', imported: 1, updated: 0, deleted: 0, ignored: 1, conflicts: 1, codes: ['E7641'] })
  const partial = parseImportSummary(409, { httpStatusCode: 409, status: 'WARNING',
    response: summary('WARNING', counts(5, 0, 1), [{ value: 'secret 42', errorCode: 'E7619' }, { errorCode: '<script>' }]) })
  assert.deepEqual(partial, { kind: 'refused', imported: 5, updated: 0, deleted: 0, ignored: 1, conflicts: 2, codes: ['E7619'] })
  // A refusal before import, and anything unreadable or failing on the server, is not success.
  assert.deepEqual(parseImportSummary(403, { httpStatusCode: 403 }),
    { kind: 'refused', imported: 0, updated: 0, deleted: 0, ignored: 0, conflicts: 0, codes: ['http-403'] })
  for (const [status, body] of [[502, null], [200, null], [200, { status: 'OK' }], [200, summary('SUCCESS', { imported: 1 })],
    [200, { response: { responseType: 'ImportSummary', status: 'SUCCESS', importCount: counts(-1) } }], [302, null]]) {
    assert.deepEqual(parseImportSummary(status, body), { kind: 'unknown' }, JSON.stringify([status, body]))
  }
})

test('the target check validates version, period type, membership, combinations, value type, zero storage and aggregation', () => {
  const mapping = checkMapping(testMapping())
  const fresh = () => structuredClone(dhis2Double().metadata)
  assert.doesNotThrow(() => checkTarget(mapping, '2.42.7.1', fresh()))
  for (const other of ['2.42.7.0', '2.42.7.1-SNAPSHOT', '2.42.7.1.1']) {
    assert.throws(() => checkTarget(mapping, other, fresh()), { code: 'target-version' })
  }
  mapping.recipient.version = '2.41'
  assert.doesNotThrow(() => checkTarget(mapping, '2.41.2', fresh()))
  assert.doesNotThrow(() => checkTarget(mapping, '2.41-SNAPSHOT', fresh()))
  const element = metadata => metadata.dataSetElements[0].dataElement
  const cases = [
    ['2.40.5', metadata => metadata, 'target-version'],
    ['2.410', metadata => metadata, 'target-version'],
    ['2.41.2', metadata => { metadata.periodType = 'Weekly' }, 'target-period-type'],
    ['2.41.2', metadata => { metadata.access = { data: { read: true, write: false } } }, 'target-authority'],
    ['2.41.2', metadata => { delete metadata.access }, 'target-authority'],
    ['2.41.2', metadata => { metadata.organisationUnits.pop() }, 'target-org-unit'],
    ['2.41.2', metadata => { metadata.organisationUnits[0].level = 1 }, 'target-org-unit-level'],
    ['2.41.2', metadata => { delete metadata.organisationUnits[0].level }, 'target-org-unit-level'],
    ['2.41.2', metadata => { metadata.categoryCombo.categoryOptionCombos = [] }, 'target-attribute-option-combo'],
    ['2.41.2', metadata => { metadata.dataSetElements = [] }, 'target-data-element'],
    ['2.41.2', metadata => { element(metadata).valueType = 'INTEGER_POSITIVE' }, 'target-value-type'],
    ['2.41.2', metadata => { element(metadata).zeroIsSignificant = false }, 'target-zero-storage'],
    ['2.41.2', metadata => { element(metadata).aggregationType = 'AVERAGE' }, 'target-aggregation'],
    ['2.41.2', metadata => { element(metadata).categoryCombo.categoryOptionCombos.shift() }, 'target-category-option-combo'],
    // A data set override of the category combination wins over the element's own.
    ['2.41.2', metadata => { metadata.dataSetElements[0].categoryCombo = { categoryOptionCombos: [{ id: ids.total }] } }, 'target-category-option-combo'],
  ]
  for (const [version, change, code] of cases) {
    const metadata = fresh()
    change(metadata)
    assert.throws(() => checkTarget(mapping, version, metadata), error => error.code === code, code)
  }
})

test('imports are synchronous, explicit and never forced, and reads stay inside one data set and period', async () => {
  const mapping = checkMapping(testMapping())
  const dhis2 = dhis2Double()
  const client = new Dhis2Client(origin, 'synthetic-token', dhis2.fetch, new AbortController().signal)
  const values = new Map([[key('2026-03', 'north', 'female'), '10']])
  assert.equal((await client.importValues(mapping, values, 'CREATE_AND_UPDATE', true)).kind, 'success')
  assert.equal(dhis2.values.size, 0)
  assert.equal((await client.importValues(mapping, values, 'CREATE_AND_UPDATE', false)).kind, 'success')
  const deleted = await client.importValues(mapping, new Map([[key('2026-03', 'north', 'female'), null]]), 'DELETE', false)
  assert.equal(deleted.kind === 'success' && deleted.deleted, 1)
  for (const request of dhis2.imports()) {
    const query = new URLSearchParams(request.query)
    assert.deepEqual([...query.keys()].sort(), ['async', 'dryRun', 'idScheme', 'importStrategy'])
    assert.equal(query.get('async'), 'false')
    assert.equal(request.authorization, 'ApiToken synthetic-token')
  }
  assert.equal((await client.values(mapping, '202603')).size, 0)
  assert.equal((await client.values(mapping, '202603', true)).get(key('2026-03', 'north', 'female')).deleted, true)
  const read = new URLSearchParams(dhis2.requests.at(-1).query)
  assert.deepEqual(read.getAll('orgUnit'), [ids.north, ids.south, ids.central])
  assert.deepEqual([read.get('dataSet'), read.get('period'), read.get('attributeOptionCombo')], [ids.dataSet, '202603', ids.aoc])
  // A transport failure after the request left is an unknown outcome, not a refusal.
  const failing = new Dhis2Client(origin, 'synthetic-token', async () => { throw new TypeError('fetch failed') }, new AbortController().signal)
  assert.deepEqual(await failing.importValues(mapping, values, 'CREATE_AND_UPDATE', false), { kind: 'unknown' })
  assert.throws(() => new Dhis2Client(origin, '', dhis2.fetch, new AbortController().signal), error => error.code === 'destination-credential')
})

test('only an explicitly requested soft deletion may have a null value', async () => {
  const mapping = checkMapping(testMapping())
  const row = { dataElement: ids.element, period: '202603', orgUnit: ids.north, categoryOptionCombo: ids.female,
    attributeOptionCombo: ids.aoc, value: null, deleted: true }
  const client = new Dhis2Client(origin, 'synthetic-token', async () => Response.json({ dataValues: [row] }), new AbortController().signal)
  await assert.rejects(client.values(mapping, '202603'), { code: 'target-unavailable' })
  assert.equal((await client.values(mapping, '202603', true)).get(key('2026-03', 'north', 'female')).deleted, true)
  row.deleted = false
  await assert.rejects(client.values(mapping, '202603', true), { code: 'target-unavailable' })
})

test('an answer without a length is read only up to 4 MiB of bytes', async () => {
  const mib = 1024 * 1024
  let pulled = 0
  let cancelled = false
  // A chunked answer far over the cap: reading must stop soon after 4 MiB.
  const endless = () => new ReadableStream({
    pull(controller) {
      pulled++
      controller.enqueue(new Uint8Array(mib).fill(0x20))
      if (pulled === 64) controller.close()
    },
    cancel() { cancelled = true },
  })
  const client = body => new Dhis2Client(origin, 'synthetic-token', async () => new Response(body, { status: 200 }), new AbortController().signal)
  await assert.rejects(client(endless()).version(), error => error.code === 'target-answer-too-large')
  assert.ok(pulled <= 6, String(pulled))
  assert.ok(cancelled)
  // Two-byte characters: 3 Mi characters are 6 MiB of bytes.
  const wide = JSON.stringify({ version: 'é'.repeat(3 * mib) })
  await assert.rejects(client(wide).version(), error => error.code === 'target-answer-too-large')
})
