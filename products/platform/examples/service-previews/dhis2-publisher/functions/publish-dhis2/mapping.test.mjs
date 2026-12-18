import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { ids, key, releaseDocument, releaseHeader, testMapping } from './doubles.mjs'
import { canonicalJson, checkMapping, checkRelease, desiredValues, dhis2Period } from './mapping.ts'

const refusedWith = code => error => error.name === 'PublishRefusal' && error.code === code

test('the committed mapping file is valid and pins one https recipient', () => {
  const mapping = checkMapping(JSON.parse(readFileSync(new URL('./mapping.json', import.meta.url), 'utf8')))
  assert.equal(mapping.recipient.origin, 'https://dhis2.example.org')
  assert.equal(mapping.source.dataset, 'births')
  assert.deepEqual(mapping.removal, { withdrawn: 'delete-owned-unchanged', newlySuppressed: 'delete-owned-unchanged' })
})

test('the mapping refuses unknown members, plain http, colliding identifiers and unsafe totals', () => {
  const cases = [
    [mapping => { mapping.extra = true }, 'mapping-invalid'],
    [mapping => { mapping.recipient.origin = 'http://dhis2.example.org' }, 'destination-not-approved'],
    [mapping => { mapping.recipient.origin = 'https://dhis2.example.org/dhis' }, 'destination-not-approved'],
    [mapping => { mapping.orgUnits.south = ids.north }, 'colliding-key'],
    [mapping => { mapping.measures.count.categoryOptionCombos.male = ids.female }, 'colliding-key'],
    [mapping => { mapping.measures.extra = { dataElement: ids.element, categoryOptionCombos: { female: ids.female } } }, 'colliding-key'],
    // A total beside the detail it adds up counts twice in DHIS2.
    [mapping => { mapping.measures.count.categoryOptionCombos._T = ids.total }, 'double-counting'],
    [mapping => { mapping.orgUnits._T = 'OuNation001' }, 'double-counting'],
    [mapping => { mapping.removal.withdrawn = 'delete-all' }, 'mapping-invalid'],
    [mapping => { mapping.limits.valuesPerPeriod = 5000 }, 'mapping-invalid'],
    [mapping => { mapping.limits.valuesPerPeriod = 251 }, 'mapping-invalid'],
    [mapping => { mapping.grain.totalOnly = ['sex'] }, 'mapping-invalid'],
  ]
  for (const [change, code] of cases) {
    assert.throws(() => checkMapping(testMapping(mapping => (change(mapping), mapping))), refusedWith(code), code)
  }
  // A total alone, with no detail beside it, is safe.
  const totalsOnly = checkMapping(testMapping(mapping => {
    mapping.measures.count.categoryOptionCombos = { _T: ids.total }
    return mapping
  }))
  assert.deepEqual(Object.keys(totalsOnly.measures.count.categoryOptionCombos), ['_T'])
})

// Two tuples of one measure double count when one detail cell matches both:
// at every position their codes are equal or one of them is the total `_T`.
// Columns: the measure's category option combinations, and the outcome.
const tuplePairs = [
  // Equal: a JSON object holds a key once, so one tuple maps once.
  [['female,child'], null],
  // Disjoint.
  [['female,child', 'male,child'], null],
  [['female,_T', 'male,_T'], null],
  [['female,_T', 'male,child'], null],
  [['_T,child', '_T,adult'], null],
  // Contained.
  [['female,_T', 'female,child'], 'double-counting'],
  [['_T,_T', 'male,adult'], 'double-counting'],
  [['_T,child', 'female,child'], 'double-counting'],
  // Overlapping, neither containing the other.
  [['female,_T', '_T,child'], 'double-counting'],
  [['_T,adult', 'male,_T'], 'double-counting'],
]

test('two partial totals that count the same detail cell are refused', () => {
  const mapping = testMapping(mapping => {
    mapping.grain.categories = ['sex', 'age']
    mapping.measures.count.categoryOptionCombos = { 'female,_T': 'CocFemale01', '_T,child': 'CocChild001' }
    return mapping
  })
  assert.throws(() => checkMapping(mapping), refusedWith('double-counting'))
})

test('each kind of tuple pair in one measure has its outcome', () => {
  for (const [tuples, outcome] of tuplePairs) {
    const mapping = testMapping(mapping => {
      mapping.grain.categories = ['sex', 'age']
      mapping.measures.count.categoryOptionCombos = Object.fromEntries(tuples.map((tuple, index) => [tuple, 'CocTuple00' + index]))
      return mapping
    })
    if (outcome === null) assert.doesNotThrow(() => checkMapping(mapping), tuples.join(' and '))
    else assert.throws(() => checkMapping(mapping), refusedWith(outcome), tuples.join(' and '))
  }
})

test('a release maps to five-part keys, with withheld cells as null and never zero', async () => {
  const mapping = checkMapping(testMapping())
  const document = releaseDocument('2026-03', 1, { cells: { 'north,female': 0, 'south,male': 'suppressed', 'central,male': 'not-applicable' } })
  const desired = desiredValues(mapping, await checkRelease(mapping, releaseHeader('2026-03', 1, { cells: { 'north,female': 0, 'south,male': 'suppressed', 'central,male': 'not-applicable' } }), document))
  assert.equal(desired.size, 6)
  assert.equal(desired.get(key('2026-03', 'north', 'female')), '0')
  assert.equal(desired.get(key('2026-03', 'north', 'male')), '10')
  assert.equal(desired.get(key('2026-03', 'south', 'male')), null)
  assert.equal(desired.get(key('2026-03', 'central', 'male')), null)
  assert.equal(dhis2Period('2026-12'), '202612')
  assert.throws(() => dhis2Period('2026-Q1'), refusedWith('period-invalid'))
})

test('a release that is not the header\'s pinned final version is refused', async () => {
  const mapping = checkMapping(testMapping())
  const header = releaseHeader('2026-03', 1)
  const cases = [
    [document => { document.dataset.id = 'deaths' }, 'source-mismatch'],
    [document => { document.dataset.definitionDigest = 'sha256:' + 'e'.repeat(64) }, 'definition-drift'],
    [document => { document.release.version = 2 }, 'release-mismatch'],
    [document => { document.release.status = 'provisional' }, 'release-mismatch'],
    [document => { document.cells[0].value = 15 }, 'content-mismatch'],
    [document => { document.periods[0].code = '2026-04' }, 'content-mismatch'],
    [document => { document.disclosure.minimumCount = 3 }, 'disclosure-mismatch'],
    [document => { delete document.disclosure }, 'disclosure-mismatch'],
  ]
  assert.equal((await checkRelease(mapping, header, releaseDocument('2026-03', 1))).release.version, 1)
  for (const [change, code] of cases) {
    const document = releaseDocument('2026-03', 1)
    change(document)
    // Every refusal but a content mismatch is checked against a header that names the changed content.
    const named = code === 'content-mismatch' ? header
      : { ...header, contentDigest: 'sha256:' + createHash('sha256').update(canonicalJson(document)).digest('hex') }
    await assert.rejects(checkRelease(mapping, named, document), refusedWith(code), code)
  }
  await assert.rejects(checkRelease(mapping, releaseHeader('2026-03', 1, { status: 'provisional' }), releaseDocument('2026-03', 1)),
    refusedWith('release-mismatch'))
  await assert.rejects(checkRelease(mapping, releaseHeader('2026-03', 1, { withdrawn: true }), releaseDocument('2026-03', 1)),
    refusedWith('content-mismatch'))
})

test('unmapped keys, ambiguous unknowns, missing cells and collisions refuse the release', () => {
  const mapping = checkMapping(testMapping())
  const sexes = { field: 'sex', vocabulary: 'sex', codes: ['female', 'male', '_T'] }
  const cases = [
    // A district the mapping does not know.
    [{ dimensions: [{ field: 'district', vocabulary: 'district', codes: ['north', 'south', 'central', 'east', '_T'] }, sexes] }, 'unmapped-key'],
    // A dimension the mapping does not grain.
    [{ dimensions: [{ field: 'district', vocabulary: 'district', codes: ['north', 'south', 'central', '_T'] }, sexes,
      { field: 'age-band', vocabulary: 'age-band', codes: ['infant', '_T'] }] }, 'unmapped-key'],
    // Births of unknown district would vanish from every DHIS2 total.
    [{ unknown: { female: 5 } }, 'ambiguous-unknown'],
    [{ unknown: { female: 'suppressed' } }, 'ambiguous-unknown'],
    [{ extraCells: [{ period: '2026-03', dimensions: { district: 'north', sex: 'female' }, measure: 'count', value: 5, status: 'rounded' }] }, 'colliding-key'],
    [{ cells: { 'north,female': 'rounded' } }, 'invalid-cell'],
  ]
  for (const [options, code] of cases) {
    const document = releaseDocument('2026-03', 1, options)
    assert.throws(() => desiredValues(mapping, document), refusedWith(code), code)
  }
  // An exact zero of unknown district changes nothing and is left out.
  const zero = releaseDocument('2026-03', 1, { unknown: {} })
  assert.equal(desiredValues(mapping, zero).size, 6)
  // A mapped cell that is absent is never read as zero.
  const missing = releaseDocument('2026-03', 1)
  missing.cells = missing.cells.filter(cell => !(cell.dimensions.district === 'central' && cell.dimensions.sex === 'male'))
  assert.throws(() => desiredValues(mapping, missing), refusedWith('missing-cell'))
  // A detail combination with no category option combination is unmapped, not dropped.
  const partial = checkMapping(testMapping(change => {
    delete change.measures.count.categoryOptionCombos.male
    return change
  }))
  assert.throws(() => desiredValues(partial, releaseDocument('2026-03', 1)), refusedWith('unmapped-key'))
  const bounded = checkMapping(testMapping(change => {
    change.limits.valuesPerPeriod = 5
    return change
  }))
  assert.throws(() => desiredValues(bounded, releaseDocument('2026-03', 1)), refusedWith('too-many-values'))
})

test('a totals-only mapping delivers the sex total and no detail', () => {
  const mapping = checkMapping(testMapping(change => {
    change.measures.count.categoryOptionCombos = { _T: ids.total }
    return change
  }))
  const desired = desiredValues(mapping, releaseDocument('2026-03', 1))
  assert.deepEqual([...desired.values()], ['20', '20', '20'])
  assert.ok([...desired.keys()].every(entry => entry.split('|')[3] === ids.total))
})

// The bytes BReg's own test pins for a count-only release document:
// `the_canonical_bytes_of_a_count_only_document_are_pinned` in
// crates/registry-breg/tests/statistics.rs. BReg appends the total code `_T` to
// every dimension's codes, and `_U` before it when the field is optional.
const bregReleaseBytes = '{"cells":[{"dimensions":{"region":"north"},"measure":"count","period":"2025-01","status":"rounded","value":5}],' +
  '"dataset":{"definitionDigest":"definition-sha256","granularity":"month","id":"enrolments","measures":[{"id":"count","type":"count"}],"periodKind":"flow","population":"programme eq \'cash-transfer\'","unit":"household"},' +
  '"dimensions":[{"codes":["north","_T"],"field":"region","vocabulary":"regions"}],' +
  '"disclosure":{"method":"minimum-count-and-rounding","minimumCount":5,"roundingBase":5,"roundingRule":"nearest-multiple-halves-up","totals":"rounded-independently"},' +
  '"periods":[{"code":"2025-01","end":"2025-02-01","ended":true,"referenceDate":"2025-01-31","start":"2025-01-01"}],' +
  '"release":{"computedAt":"2025-02-01T00:00:00Z","packageDigest":"package-sha256","period":"2025-01","snapshot":"opaque-snapshot","status":"final","version":7}}'

test('a release document as BReg writes it maps, with its total code skipped', () => {
  const mapping = checkMapping(testMapping(change => {
    change.grain = { orgUnit: 'region', categories: [], totalOnly: [] }
    change.orgUnits = { north: ids.north }
    change.measures = { count: { dataElement: ids.element, categoryOptionCombos: { '': ids.female } } }
    return change
  }))
  const desired = desiredValues(mapping, JSON.parse(bregReleaseBytes))
  assert.deepEqual([...desired], [[[ids.element, '202501', ids.north, ids.female, ids.aoc].join('|'), '5']])
})

test('a release document as BReg stores it is the content its header names', async () => {
  const checked = checkMapping(testMapping())
  const mapping = { ...checked, source: { ...checked.source, dataset: 'enrolments', definitionDigest: 'definition-sha256' } }
  const header = {
    dataset: 'enrolments', period: '2025-01', version: 7, status: 'final', definitionDigest: 'definition-sha256',
    packageDigest: 'package-sha256', contentDigest: 'sha256:' + createHash('sha256').update(bregReleaseBytes).digest('hex'),
  }
  const document = JSON.parse(bregReleaseBytes)
  assert.equal((await checkRelease(mapping, header, document)).release.version, 7)
  document.cells[0].value = 10
  await assert.rejects(checkRelease(mapping, header, document), refusedWith('content-mismatch'))
})
