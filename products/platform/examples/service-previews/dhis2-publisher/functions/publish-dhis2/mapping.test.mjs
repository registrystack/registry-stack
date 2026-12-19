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

test('the mapping refuses unknown members, plain http, colliding identifiers and unsafe tables', () => {
  const cases = [
    [mapping => { mapping.extra = true }, 'mapping-invalid'],
    [mapping => { delete mapping.grain.orgUnitLevel }, 'mapping-invalid'],
    [mapping => { mapping.grain.orgUnitLevel = 0 }, 'mapping-invalid'],
    [mapping => { mapping.recipient.origin = 'http://dhis2.example.org' }, 'destination-not-approved'],
    [mapping => { mapping.recipient.origin = 'https://dhis2.example.org/dhis' }, 'destination-not-approved'],
    [mapping => { mapping.orgUnits.south = ids.north }, 'colliding-key'],
    [mapping => { mapping.tables[0].categoryOptionCombos.male = ids.female }, 'colliding-key'],
    [mapping => {
      mapping.tables.push({ table: 'district.sex', measure: 'extra', dataElement: ids.element, categoryOptionCombos: { female: ids.female } })
    }, 'colliding-key'],
    [mapping => {
      mapping.tables.push({ table: 'district.sex', measure: 'count', dataElement: ids.element, categoryOptionCombos: { female: ids.female } })
    }, 'colliding-key'],
    // A table beside a coarser table of the same measure counts twice in DHIS2.
    [mapping => {
      mapping.tables.push({ table: 'district', measure: 'count', dataElement: ids.element, categoryOptionCombos: { '': ids.total } })
    }, 'double-counting'],
    // A table without the organisation-unit dimension cannot be mapped.
    [mapping => {
      mapping.tables = [{ table: '_total', measure: 'count', dataElement: ids.element, categoryOptionCombos: { '': ids.total } }]
    }, 'double-counting'],
    [mapping => {
      mapping.tables = [{ table: 'sex', measure: 'count', dataElement: ids.element, categoryOptionCombos: { female: ids.female, male: ids.male } }]
    }, 'double-counting'],
    // `_T` is not a valid code in the v2 table shape.
    [mapping => { mapping.tables[0].categoryOptionCombos._T = ids.total }, 'mapping-invalid'],
    [mapping => { mapping.orgUnits._T = 'OuNation001' }, 'mapping-invalid'],
    [mapping => { mapping.removal.withdrawn = 'delete-all' }, 'mapping-invalid'],
    [mapping => { mapping.limits.valuesPerPeriod = 5000 }, 'mapping-invalid'],
    [mapping => { mapping.limits.valuesPerPeriod = 251 }, 'mapping-invalid'],
    [mapping => { mapping.tables = [] }, 'mapping-invalid'],
  ]
  for (const [change, code] of cases) {
    const mapping = testMapping()
    change(mapping)
    assert.throws(() => checkMapping(mapping), refusedWith(code), code)
  }
  // A coarser table alone, with no finer table beside it, is safe.
  const totalsOnly = checkMapping(testMapping(mapping => {
    mapping.tables = [{ table: 'district', measure: 'count', dataElement: ids.element, categoryOptionCombos: { '': ids.total } }]
    return mapping
  }))
  assert.deepEqual(totalsOnly.tables.map(entry => [entry.table, Object.keys(entry.categoryOptionCombos)]), [['district', ['']]])
  // Two tables of the same measure sent to two distinct data elements do not add together.
  const separateElements = checkMapping(testMapping(mapping => {
    mapping.tables.push({ table: 'district', measure: 'count', dataElement: 'BrthTotl001', categoryOptionCombos: { '': ids.total } })
    return mapping
  }))
  assert.equal(separateElements.tables.length, 2)
})

// Sending two tables of the same measure to one data element double counts:
// either one table is coarser than the other (a total beside its detail) or
// both tables partition the same district population in different ways.
const tablePairs = [
  [['district.sex', 'district'], 'double-counting'],
  [['district', 'district.sex'], 'double-counting'],
  [['district.sex.age', 'district.sex'], 'double-counting'],
  [['district.sex.age', 'district'], 'double-counting'],
  [['district.sex', 'district.age'], 'double-counting'],
]

test('two tables of the same measure mapped to one data element are refused', () => {
  for (const [tables, outcome] of tablePairs) {
    const entryFor = (table, index) => {
      const categories = table.split('.').filter(field => field !== 'district')
      const key = categories.map(field => field + '1').join(',')
      return { table, measure: 'count', dataElement: ids.element, categoryOptionCombos: { [key]: 'CocTable00' + index } }
    }
    const mapping = testMapping(mapping => {
      mapping.tables = tables.map(entryFor)
      return mapping
    })
    assert.throws(() => checkMapping(mapping), refusedWith(outcome), tables.join(' and '))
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

test('a release that is not the header\'s pinned final v2 version is refused', async () => {
  const mapping = checkMapping(testMapping())
  const header = releaseHeader('2026-03', 1)
  const cases = [
    [document => { document.format = 'id.registrystack.org/formats/breg/statistics/v1' }, 'content-mismatch', true],
    [document => { delete document.format }, 'content-mismatch', true],
    [document => { document.dataset.id = 'deaths' }, 'source-mismatch', true],
    [document => { document.dataset.definitionDigest = 'sha256:' + 'e'.repeat(64) }, 'definition-drift', true],
    [document => { document.release.version = 2 }, 'release-mismatch', true],
    [document => { document.release.status = 'provisional' }, 'release-mismatch', true],
    [document => { document.tables[0].cells[0].value = 15 }, 'content-mismatch', false],
    [document => { document.periods[0].code = '2026-04' }, 'content-mismatch', false],
    [document => { document.disclosure.minimumCount = 3 }, 'disclosure-mismatch', true],
    [document => { delete document.disclosure.contributor }, 'disclosure-mismatch', true],
    [document => { document.disclosure.contributor = { type: 'field', field: '' } }, 'disclosure-mismatch', true],
    [document => { document.disclosure.contributor = { type: 'unknown' } }, 'disclosure-mismatch', true],
    [document => { delete document.disclosure }, 'disclosure-mismatch', true],
  ]
  assert.equal((await checkRelease(mapping, header, releaseDocument('2026-03', 1))).release.version, 1)
  // Any valid disclosure.contributor is accepted without pinning its value.
  const fieldContributor = { type: 'field', field: 'mother-id' }
  const fieldHeader = releaseHeader('2026-03', 1, { contributor: fieldContributor })
  const fieldDoc = releaseDocument('2026-03', 1, { contributor: fieldContributor })
  assert.equal((await checkRelease(mapping, fieldHeader, fieldDoc)).disclosure.contributor.type, 'field')
  for (const [change, code, rehash] of cases) {
    const document = releaseDocument('2026-03', 1)
    change(document)
    const named = rehash
      ? { ...header, contentDigest: 'sha256:' + createHash('sha256').update(canonicalJson(document)).digest('hex') }
      : header
    await assert.rejects(checkRelease(mapping, named, document), refusedWith(code), code)
  }
  await assert.rejects(checkRelease(mapping, releaseHeader('2026-03', 1, { status: 'provisional' }), releaseDocument('2026-03', 1)),
    refusedWith('release-mismatch'))
  await assert.rejects(checkRelease(mapping, releaseHeader('2026-03', 1, { withdrawn: true }), releaseDocument('2026-03', 1)),
    refusedWith('content-mismatch'))
})

test('unmapped keys, ambiguous unknowns, missing cells and collisions refuse the release', () => {
  const mapping = checkMapping(testMapping())
  const sexes = { field: 'sex', vocabulary: 'sex', codes: ['female', 'male'] }
  const cases = [
    // A district the mapping does not know.
    [{ dimensions: [{ field: 'district', vocabulary: 'district', codes: ['north', 'south', 'central', 'east'] }, sexes] }, 'unmapped-key'],
    // A release that does not publish the mapped table.
    [{ tables: [{ id: 'district', dimensions: ['district'], cells: [] }, { id: '_total', dimensions: [], cells: [] }] }, 'unmapped-key'],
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
  missing.tables[0].cells = missing.tables[0].cells.filter(cell => !(cell.dimensions.district === 'central' && cell.dimensions.sex === 'male'))
  assert.throws(() => desiredValues(mapping, missing), refusedWith('missing-cell'))
  // A detail combination with no category option combination is unmapped, not dropped.
  const partial = checkMapping(testMapping(change => {
    delete change.tables[0].categoryOptionCombos.male
    return change
  }))
  assert.throws(() => desiredValues(partial, releaseDocument('2026-03', 1)), refusedWith('unmapped-key'))
  const bounded = checkMapping(testMapping(change => {
    change.limits.valuesPerPeriod = 5
    return change
  }))
  assert.throws(() => desiredValues(bounded, releaseDocument('2026-03', 1)), refusedWith('too-many-values'))
})

test('a coarser-table mapping delivers the district table and no sex detail', () => {
  const mapping = checkMapping(testMapping(change => {
    change.tables = [{ table: 'district', measure: 'count', dataElement: ids.element, categoryOptionCombos: { '': ids.total } }]
    return change
  }))
  const desired = desiredValues(mapping, releaseDocument('2026-03', 1))
  assert.deepEqual([...desired.values()], ['20', '20', '20'])
  assert.ok([...desired.keys()].every(entry => entry.split('|')[3] === ids.total))
})

// The bytes BReg's own test pins for a count-only v2 release document:
// `the_canonical_bytes_of_a_count_only_document_are_pinned` in
// crates/registry-breg/tests/statistics.rs.
const bregReleaseBytes = '{"dataset":{"definitionDigest":"definition-sha256","granularity":"month","id":"enrolments","measures":[{"id":"count","type":"count"}],"periodKind":"flow","population":"programme eq \'cash-transfer\'","unitType":"household"},' +
  '"dimensions":[{"codes":["north"],"field":"region","vocabulary":"regions"}],' +
  '"disclosure":{"contributor":{"type":"each-record"},"method":"minimum-count-and-rounding","minimumCount":5,"roundingBase":5,"roundingRule":"nearest-multiple-halves-up","totals":"rounded-independently"},' +
  '"format":"id.registrystack.org/formats/breg/statistics/v2",' +
  '"periods":[{"code":"2025-01","end":"2025-02-01","ended":true,"referenceDate":"2025-01-31","start":"2025-01-01"}],' +
  '"release":{"computedAt":"2025-02-01T00:00:00Z","packageDigest":"package-sha256","period":"2025-01","snapshot":"opaque-snapshot","status":"final","version":7},' +
  '"tables":[{"cells":[{"dimensions":{"region":"north"},"measure":"count","period":"2025-01","status":"rounded","value":5}],"dimensions":["region"],"id":"region"}]}'

test('a release document as BReg writes it maps from its published table', () => {
  const mapping = checkMapping(testMapping(change => {
    change.grain.orgUnit = 'region'
    change.orgUnits = { north: ids.north }
    change.tables = [{ table: 'region', measure: 'count', dataElement: ids.element, categoryOptionCombos: { '': ids.female } }]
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
  document.tables[0].cells[0].value = 10
  await assert.rejects(checkRelease(mapping, header, document), refusedWith('content-mismatch'))
})
