// Test doubles for the publisher: synthetic monthly birth releases shaped as
// BReg publishes them, a stand-in for the generated statistics client, and a
// DHIS2 aggregate data value API held in memory. All data is synthetic.
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { RegistryError } from '@registrystack/client/core'
import { canonicalJson } from './mapping.ts'

export const digestOf = text => 'sha256:' + createHash('sha256').update(text).digest('hex')
export const definitionDigest = digestOf('births definition')
export const origin = 'http://127.0.0.1:9'
export const user = 'births-publisher'
// BReg writes its times with chrono's to_rfc3339, which states UTC as +00:00.
const timestamp = '2026-04-02T09:00:00+00:00'

export const ids = {
  dataSet: 'BrthMnthly1', exactDataSet: 'ExactMonth1', aoc: 'HllvX50cXC0', element: 'BrthLive001',
  female: 'CocFemale01', male: 'CocMale0001', total: 'CocTotal001',
  north: 'OuNorth0001', south: 'OuSouth0001', central: 'OuCentral01',
}

/** The example's mapping file, pointed at the synthetic definition and a test origin. */
export function testMapping(change = mapping => mapping, recipient = origin) {
  const mapping = JSON.parse(readFileSync(new URL('./mapping.json', import.meta.url), 'utf8'))
  mapping.source.definitionDigest = definitionDigest
  mapping.recipient.origin = recipient
  return change(mapping)
}

/** The DHIS2 key of one mapped cell, such as key('2026-03', 'north', 'female'). */
export function key(period, district, sex) {
  return [ids.element, period.replace('-', ''), ids[district], ids[sex], ids.aoc].join('|')
}

const districts = ['north', 'south', 'central']
const sexes = ['female', 'male']

/**
 * A released document for one month in the v2 table shape. `cells` overrides a
 * cell by 'district,sex' with a number or a withheld status; every other detail
 * cell is a rounded 10. `unknown` adds BReg's unknown district `_U`, as for an
 * optional field, with its cells by sex (an exact 0 unless given). Coarser
 * tables add up the stated detail, rounded to the base of 5 as BReg rounds
 * totals independently; a withheld detail cell adds nothing here.
 */
export function releaseDocument(period, version, {
  digest = definitionDigest,
  cells = {}, dimensions, tables, extraCells = [], unknown, contributor = { type: 'each-record' },
} = {}) {
  const rows = unknown ? [...districts, '_U'] : districts
  const detail = {}
  for (const district of rows) {
    for (const sex of sexes) {
      detail[district + ',' + sex] = district === '_U' ? unknown[sex] ?? 0 : cells[district + ',' + sex] ?? 10
    }
  }
  const stated = (value, exact) => value === 0 || exact ? 'exact' : 'rounded'
  const cell = (dims, value, exactKey) => typeof value === 'number'
    ? { period, dimensions: dims, measure: 'count', value, status: stated(value, exactKey && cells.exact?.includes(exactKey)) }
    : { period, dimensions: dims, measure: 'count', value: null, status: value }
  const sum = (district, sex) => {
    const value = Object.entries(detail).filter(([at, entry]) => typeof entry === 'number'
      && (district === null || at.startsWith(district + ',')) && (sex === null || at.endsWith(',' + sex)))
      .reduce((total, [, entry]) => total + entry, 0)
    return Math.round(value / 5) * 5
  }
  const detailCells = []
  for (const district of rows) {
    for (const sex of sexes) {
      const at = district + ',' + sex
      detailCells.push(cell({ district, sex }, detail[at], at))
    }
  }
  const byDistrict = rows.map(district => cell({ district }, sum(district, null)))
  const bySex = sexes.map(sex => cell({ sex }, sum(null, sex)))
  const grandTotal = [cell({}, sum(null, null))]
  // A month's end is exclusive and its reference date is its last day
  // (period_for_code in crates/registry-breg/src/statistics.rs).
  const [year, month] = period.split('-').map(Number)
  const day = date => date.toISOString().slice(0, 10)
  const end = day(new Date(Date.UTC(year, month, 1)))
  const referenceDate = day(new Date(Date.UTC(year, month, 0)))
  // A stored release names no version or digest of itself in `periods`
  // (document_for in crates/registry-breg/src/postgres/statistics.rs).
  return {
    format: 'id.registrystack.org/formats/breg/statistics/v2',
    dataset: {
      id: 'births', unitType: 'birth', measures: [{ id: 'count', type: 'count' }], periodKind: 'flow', granularity: 'month',
      population: 'district ne null', definitionDigest: digest,
    },
    periods: [{ code: period, start: period + '-01', end, referenceDate, ended: true }],
    dimensions: dimensions ?? [
      { field: 'district', vocabulary: 'district', codes: [...rows] },
      { field: 'sex', vocabulary: 'sex', codes: [...sexes] },
    ],
    tables: tables ?? [
      { id: 'district.sex', dimensions: ['district', 'sex'], cells: [...detailCells, ...extraCells] },
      { id: 'district', dimensions: ['district'], cells: byDistrict },
      { id: 'sex', dimensions: ['sex'], cells: bySex },
      { id: '_total', dimensions: [], cells: grandTotal },
    ],
    release: { period, version, status: 'final', snapshot: null, computedAt: timestamp, packageDigest: digestOf('package ' + period + ' ' + version) },
    // DisclosureDocument::for_release in crates/registry-breg/src/statistics.rs.
    disclosure: {
      method: 'minimum-count-and-rounding', minimumCount: 5, roundingBase: 5,
      roundingRule: 'nearest-multiple-halves-up', totals: 'rounded-independently', contributor,
    },
  }
}

/**
 * A release header as BReg lists it (ReleaseVersionHeader in
 * crates/registry-breg/src/statistics.rs): `contentDigest` is the SHA-256 of
 * the document's canonical bytes, and a withdrawn version keeps its header
 * with the withdrawal and without a content digest. `options` are the
 * document's, as releaseDocument takes them.
 */
export function releaseHeader(period, version, { withdrawn = false, status = 'final', ...options } = {}) {
  return {
    dataset: 'births', period, version, status, snapshot: null, computedAt: timestamp,
    packageDigest: digestOf('package ' + period + ' ' + version), definitionDigest: options.digest ?? definitionDigest,
    ...withdrawn
      ? { withdrawal: { withdrawnAt: timestamp, reason: 'computation-error' } }
      : { contentDigest: digestOf(canonicalJson(releaseDocument(period, version, options))) },
  }
}

// BReg only lists definitions that have stored releases, including withdrawn ones.
export function releaseDefinitions(releases, active = definitionDigest) {
  const entries = [...releases.values()].filter(entry => !entry.lost)
  const groups = Map.groupBy(entries, entry => entry.header.definitionDigest)
  return [...groups].map(([digest, versions]) => {
    const periods = versions.map(entry => entry.header.period).sort()
    return { definitionDigest: digest, active: digest === active, firstPeriod: periods[0], lastPeriod: periods.at(-1),
      releases: versions.length, withdrawn: versions.filter(entry => entry.withdrawn).length }
  }).sort((a, b) => Number(b.active) - Number(a.active))
}

function refusal(status, code) {
  return new RegistryError({
    kind: 'refused', reason: 'refused', status, outcomeUnknown: false,
    problem: { code, detail: 'upstream-canary', traceId: 'a'.repeat(32) },
  })
}

/**
 * One page of release headers as BReg lists them: period descending, then
 * version descending, after the last header of the previous page, with a next
 * cursor only when more follow (list_releases in
 * crates/registry-breg/src/postgres/statistics.rs). BReg's cursor is an opaque
 * signed token; this one is opaque to the function too, and carries the
 * double's cursor generation.
 */
export function releasePage(releases, limit, cursor, generation = 0) {
  const after = cursor === undefined || cursor === null ? null : JSON.parse(Buffer.from(cursor, 'base64url').toString())
  const before = (header, mark) => header.period < mark.period || (header.period === mark.period && header.version < mark.version)
  const sorted = [...releases.values()].filter(entry => !entry.lost).map(entry => entry.header)
    .sort((a, b) => b.period.localeCompare(a.period) || b.version - a.version)
    .filter(header => after === null || before(header, after))
  const items = sorted.slice(0, limit)
  const last = items.at(-1)
  const nextCursor = sorted.length > limit
    ? Buffer.from(JSON.stringify({ period: last.period, version: last.version, generation })).toString('base64url') : null
  return { items, nextCursor }
}

/**
 * The newest final version of a period that is not withdrawn, as BReg's
 * `GET /releases/{period}?status=final` reads it (read_version in
 * crates/registry-breg/src/postgres/statistics.rs); none answers 404.
 */
export function latestFinal(releases, period) {
  return [...releases.values()]
    .filter(entry => entry.header.period === period && entry.header.status === 'final' && !entry.withdrawn && !entry.lost)
    .sort((a, b) => b.header.version - a.header.version)[0]
}

/**
 * The generated `births` service client as a function sees it, over releases
 * the test publishes, corrects and withdraws. Calls are recorded.
 */
export function bregDouble() {
  const releases = new Map()
  const calls = []
  let unavailable = false
  let cursorGeneration = 0
  const release = {
    publish(period, version, options = {}) {
      releases.set(period + '/' + version, { header: releaseHeader(period, version, options), document: releaseDocument(period, version, options) })
    },
    withdraw(period, version) {
      const entry = releases.get(period + '/' + version)
      entry.header = releaseHeader(period, version, { withdrawn: true })
      entry.withdrawn = true
    },
    // A version BReg no longer finds, as after a definition was replaced.
    lose(period, version) {
      releases.get(period + '/' + version).lost = true
    },
    unavailable(value = true) {
      unavailable = value
    },
    // Every cursor issued so far is refused from now on, as BReg refuses one
    // that expired or was issued for an earlier package (crates/registry-breg/src/cursor.rs).
    expireCursors() {
      cursorGeneration++
    },
  }
  const client = {
    async statistics_births_list_releasesPage(options, cursor) {
      calls.push(['list-releases', options.query.limit, cursor ?? null])
      if (unavailable) throw refusal(503, 'service.unavailable')
      // BReg answers a cursor it no longer accepts with this refusal (the release
      // list in crates/registry-breg/src/api/statistics.rs).
      if (cursor !== undefined && cursor !== null
        && (JSON.parse(Buffer.from(cursor, 'base64url').toString()).generation ?? 0) !== cursorGeneration) {
        throw refusal(400, 'query.cursor-invalid')
      }
      const items = releasePage(releases, options.query.limit, cursor, cursorGeneration)
      return { items: structuredClone(items.items), nextCursor: items.nextCursor }
    },
    async call(operation, values) {
      if (operation === 'statistics.births.list-release-definitions') {
        calls.push([operation])
        if (unavailable) throw refusal(503, 'service.unavailable')
        return { data: { definitions: releaseDefinitions(releases) }, headers: new Headers() }
      }
      const { period, version } = values.path
      if (operation === 'statistics.births.read-latest-release') {
        calls.push([operation, period, values.query?.status ?? null])
        if (values.query?.status !== 'final') throw new Error('unexpected status selection')
        if (unavailable) throw refusal(503, 'service.unavailable')
        const entry = latestFinal(releases, period)
        if (!entry) throw refusal(404, 'resource.not-found')
        return { data: structuredClone(entry.document), headers: new Headers() }
      }
      calls.push([operation, period, version])
      if (operation !== 'statistics.births.read-release-version') throw new Error('unexpected operation')
      if (unavailable) throw refusal(503, 'service.unavailable')
      const entry = releases.get(period + '/' + version)
      if (!entry || entry.lost) throw refusal(404, 'resource.not-found')
      if (entry.withdrawn) throw refusal(410, 'statistical-dataset.version-withdrawn')
      return { data: structuredClone(entry.document), headers: new Headers() }
    },
  }
  return { client, calls, release }
}

/**
 * DHIS2's aggregate data value API in memory: a monthly data set, value
 * imports with dry runs, conflicts for locked periods or chosen keys, soft
 * deletion, scoped reads and the import summary DHIS2 2.42 sends.
 */
export function dhis2Double({ version = '2.42.7.1', zeroIsSignificant = true, at = origin } = {}) {
  const values = new Map()
  const requests = []
  const locked = new Set()
  const conflicting = new Set()
  let crashAfterApply = 0
  const combos = new Set([ids.female, ids.male, ids.total])
  const units = new Set([ids.north, ids.south, ids.central])
  const metadata = {
    access: { data: { read: true, write: true } },
    periodType: 'Monthly',
    organisationUnits: [...units].map(id => ({ id, level: 2 })),
    categoryCombo: { categoryOptionCombos: [{ id: ids.aoc }] },
    dataSetElements: [{
      dataElement: {
        id: ids.element, valueType: 'INTEGER_ZERO_OR_POSITIVE', zeroIsSignificant, aggregationType: 'SUM',
        categoryCombo: { categoryOptionCombos: [...combos].map(id => ({ id })) },
      },
    }],
  }
  const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

  function importValues(query, body) {
    const strategy = query.get('importStrategy')
    const dryRun = query.get('dryRun') === 'true'
    if (!['CREATE_AND_UPDATE', 'DELETE'].includes(strategy) || query.has('force') || query.has('skipAudit')
      || query.get('async') !== 'false' || body?.dataSet !== ids.dataSet) {
      return json(400, { httpStatus: 'Bad Request', httpStatusCode: 400, status: 'ERROR', message: 'Refused by the double.' })
    }
    const count = { imported: 0, updated: 0, ignored: 0, deleted: 0 }
    const conflicts = []
    const apply = []
    body.dataValues.forEach((value, index) => {
      const k = [value.dataElement, value.period, value.orgUnit, value.categoryOptionCombo, value.attributeOptionCombo].join('|')
      const valid = value.dataElement === ids.element && units.has(value.orgUnit) && combos.has(value.categoryOptionCombo)
        && value.attributeOptionCombo === ids.aoc && /^[0-9]{6}$/u.test(value.period)
      if (!valid) conflicts.push({ object: value.orgUnit, value: 'synthetic', errorCode: 'E7617', indexes: [index] })
      else if (locked.has(value.period)) conflicts.push({ object: value.period, value: 'Period is locked', errorCode: 'E7641', indexes: [index] })
      else if (conflicting.has(k)) conflicts.push({ object: value.value, value: 'synthetic conflict 99', errorCode: 'E7619', indexes: [index] })
      else if (strategy === 'DELETE') {
        if (values.get(k) && !values.get(k).deleted) {
          count.deleted++
          apply.push(() => values.set(k, { value: null, storedBy: user, deleted: true }))
        } else count.ignored++
      } else if (value.value === '0' && !zeroIsSignificant) count.ignored++
      else {
        const stored = values.get(k)
        if (stored && !stored.deleted) count.updated++
        else count.imported++
        apply.push(() => values.set(k, { value: value.value, storedBy: user, deleted: false }))
      }
    })
    if (!dryRun) for (const change of apply) change()
    count.ignored += conflicts.length
    const failed = conflicts.length > 0
    const summary = {
      responseType: 'ImportSummary', status: failed ? 'WARNING' : 'SUCCESS', importOptions: { dryRun, importStrategy: strategy },
      description: failed ? 'Import process completed with conflicts.' : 'Import process completed successfully', importCount: count,
      conflicts, dataSetComplete: 'false',
    }
    if (!dryRun && crashAfterApply > 0) {
      crashAfterApply--
      throw new TypeError('fetch failed')
    }
    return json(failed ? 409 : 200, {
      httpStatus: failed ? 'Conflict' : 'OK', httpStatusCode: failed ? 409 : 200, status: failed ? 'WARNING' : 'OK',
      message: failed ? 'One more conflicts encountered, please check import summary.' : 'Import was successful.', response: summary,
    })
  }

  async function fetch(input, init = {}) {
    const url = new URL(input)
    const method = init.method ?? 'GET'
    const body = init.body ? JSON.parse(init.body) : undefined
    requests.push({ method, path: url.pathname, query: url.search, body, authorization: init.headers?.authorization })
    if (url.origin !== at || init.headers?.authorization !== 'ApiToken synthetic-token') return json(401, { httpStatusCode: 401 })
    if (method === 'GET' && url.pathname === '/api/system/info') return json(200, { version })
    if (method === 'GET' && url.pathname === '/api/me') return json(200, { username: user })
    if (method === 'GET' && url.pathname === '/api/dataSets/' + ids.dataSet) return json(200, structuredClone(metadata))
    if (method === 'POST' && url.pathname === '/api/dataValueSets') return importValues(url.searchParams, body)
    if (method === 'GET' && url.pathname === '/api/dataValueSets') {
      const query = url.searchParams
      if (query.get('dataSet') !== ids.dataSet || !query.get('period')) return json(409, { httpStatusCode: 409 })
      const orgUnits = new Set(query.getAll('orgUnit'))
      const includeDeleted = query.get('includeDeleted') === 'true'
      const dataValues = [...values].map(([k, stored]) => {
        const [dataElement, period, orgUnit, categoryOptionCombo, attributeOptionCombo] = k.split('|')
        return { dataElement, period, orgUnit, categoryOptionCombo, attributeOptionCombo, value: stored.value,
          storedBy: stored.storedBy, created: timestamp, lastUpdated: timestamp, followup: false, ...(stored.deleted && { deleted: true }) }
      }).filter(row => row.period === query.get('period') && orgUnits.has(row.orgUnit)
        && row.attributeOptionCombo === query.get('attributeOptionCombo') && (includeDeleted || !row.deleted))
      return json(200, { dataSet: ids.dataSet, dataValues })
    }
    return json(404, { httpStatusCode: 404 })
  }

  return {
    fetch, values, requests, locked, conflicting, metadata,
    crashAfterApply(times = 1) { crashAfterApply = times },
    // A person editing a value in DHIS2's data entry app.
    edit(k, value) { values.set(k, { value, storedBy: 'data-clerk', deleted: false }) },
    current(k) {
      const stored = values.get(k)
      return stored && !stored.deleted ? stored.value : undefined
    },
    imports: () => requests.filter(request => request.method === 'POST'),
  }
}

export function exactDocument(value = 1) {
  const doc = releaseDocument('2026-03', 1, { cells: { 'north,female': value } })
  delete doc.release
  delete doc.disclosure
  doc.exact = { accessProfile: 'births-exact-reader', evaluatedAt: new Date().toISOString().slice(0, 10) }
  for (const table of doc.tables) {
    for (const row of table.cells) {
      row.status = 'exact'
      if (!table.dimensions.length || table.id === 'district' && row.dimensions.district === 'north'
        || table.id === 'sex' && row.dimensions.sex === 'female') row.value = (table.id === 'district' ? 10 : table.id === 'sex' ? 20 : 50) + value
    }
  }
  return doc
}

export function exactApproval() {
  return {
    scope: 'statistics-officer', period: '2026-03', batch: 1, evaluatedAt: new Date().toISOString().slice(0, 10), action: 'deliver',
    agreement: 'synthetic-agreement', approvedBy: 'registry-owner', smallCells: 'owner-approved',
    retainUntil: new Date(Date.now() + 2 * 86400000).toISOString().slice(0, 10),
    correction: 'next-batch-only', revocation: 'delete-owned-unchanged',
  }
}
