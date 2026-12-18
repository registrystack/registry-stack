import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { ids, key, releaseDocument, releaseHeader, testMapping } from './doubles.mjs'
import { checkMapping, checkRelease, desiredValues, dhis2Period } from './mapping.ts'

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

test('a release maps to five-part keys, with withheld cells as null and never zero', () => {
  const mapping = checkMapping(testMapping())
  const document = releaseDocument('2026-03', 1, { cells: { 'north,female': 0, 'south,male': 'suppressed', 'central,male': 'not-applicable' } })
  const desired = desiredValues(mapping, checkRelease(mapping, releaseHeader('2026-03', 1), document))
  assert.equal(desired.size, 6)
  assert.equal(desired.get(key('2026-03', 'north', 'female')), '0')
  assert.equal(desired.get(key('2026-03', 'north', 'male')), '10')
  assert.equal(desired.get(key('2026-03', 'south', 'male')), null)
  assert.equal(desired.get(key('2026-03', 'central', 'male')), null)
  assert.equal(dhis2Period('2026-12'), '202612')
  assert.throws(() => dhis2Period('2026-Q1'), refusedWith('period-invalid'))
})

test('a release that is not the header\'s pinned final version is refused', () => {
  const mapping = checkMapping(testMapping())
  const header = releaseHeader('2026-03', 1)
  const cases = [
    [document => { document.dataset.id = 'deaths' }, 'source-mismatch'],
    [document => { document.dataset.definitionDigest = 'sha256:' + 'e'.repeat(64) }, 'definition-drift'],
    [document => { document.release.version = 2 }, 'release-mismatch'],
    [document => { document.release.status = 'provisional' }, 'release-mismatch'],
    [document => { document.periods[0].version.contentDigest = 'sha256:' + 'c'.repeat(64) }, 'content-mismatch'],
    [document => { document.disclosure.minimumCount = 3 }, 'disclosure-mismatch'],
    [document => { delete document.disclosure }, 'disclosure-mismatch'],
  ]
  for (const [change, code] of cases) {
    const document = releaseDocument('2026-03', 1)
    change(document)
    assert.throws(() => checkRelease(mapping, header, document), refusedWith(code), code)
  }
  assert.throws(() => checkRelease(mapping, releaseHeader('2026-03', 1, { status: 'provisional' }), releaseDocument('2026-03', 1)),
    refusedWith('release-mismatch'))
  assert.throws(() => checkRelease(mapping, releaseHeader('2026-03', 1, { withdrawn: true }), releaseDocument('2026-03', 1)),
    refusedWith('content-mismatch'))
})

test('unmapped keys, ambiguous unknowns, missing cells and collisions refuse the release', () => {
  const mapping = checkMapping(testMapping())
  const sexes = { field: 'sex', vocabulary: 'sex', codes: ['female', 'male'] }
  const unknownCell = (value, status) => ({ period: '2026-03', dimensions: { district: '_U', sex: 'female' }, measure: 'count', value, status })
  const cases = [
    // A district the mapping does not know.
    [{ dimensions: [{ field: 'district', vocabulary: 'district', codes: ['north', 'south', 'central', 'east'] }, sexes] }, 'unmapped-key'],
    // A dimension the mapping does not grain.
    [{ dimensions: [{ field: 'district', vocabulary: 'district', codes: ['north', 'south', 'central'] }, sexes,
      { field: 'age-band', vocabulary: 'age-band', codes: ['infant'] }] }, 'unmapped-key'],
    // Births of unknown district would vanish from every DHIS2 total.
    [{ extraCells: [unknownCell(5, 'rounded')] }, 'ambiguous-unknown'],
    [{ extraCells: [unknownCell(null, 'suppressed')] }, 'ambiguous-unknown'],
    [{ extraCells: [{ period: '2026-03', dimensions: { district: 'north', sex: 'female' }, measure: 'count', value: 5, status: 'rounded' }] }, 'colliding-key'],
    [{ cells: { 'north,female': 'rounded' } }, 'invalid-cell'],
  ]
  for (const [options, code] of cases) {
    const document = releaseDocument('2026-03', 1, options)
    assert.throws(() => desiredValues(mapping, document), refusedWith(code), code)
  }
  // An exact zero of unknown district changes nothing and is left out.
  const zero = releaseDocument('2026-03', 1, { extraCells: [unknownCell(0, 'exact')] })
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
  assert.deepEqual([...desired.values()], ['60', '60', '60'])
  assert.ok([...desired.keys()].every(entry => entry.split('|')[3] === ids.total))
})
