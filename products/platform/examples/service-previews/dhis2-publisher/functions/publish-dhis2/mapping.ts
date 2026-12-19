// The owner's mapping from one BReg statistical dataset to one DHIS2 data set,
// and the rules that turn one pinned final release into DHIS2 data values.
// Every refusal carries a fixed code and never a statistical value.

export const statisticsFormat = 'id.registrystack.org/formats/breg/statistics/v2'
export const totalTable = '_total'
export const unknown = '_U'
// A period's receipt is one service store entry of at most 65,536 bytes of
// JSON. One stored value costs at most 76 bytes there: a 54-character target
// key, a count of up to 16 digits (the largest safe integer) and 6 bytes of
// quotes, colon and comma. During a correction a receipt holds three value
// maps at once (delivered, pending and carried forward), so 250 values a
// period cost at most 3 * 250 * 76 = 57,000 bytes, leaving over 8 KiB for the
// rest of the receipt. A receipt that still outgrows the entry stops its
// period as `receipt-too-large`.
export const maximumValuesPerPeriod = 250

export type MappedTable = {
  table: string
  dimensions: string[]
  measure: string
  dataElement: string
  categoryOptionCombos: Record<string, string>
}
export type Mapping = {
  revision: string
  source: { dataset: string; definitionDigest: string; granularity: 'month' }
  recipient: { name: string; origin: string; version: string; dataSet: string; attributeOptionCombo: string }
  disclosure: { method: string; minimumCount?: number; roundingBase?: number }
  grain: { orgUnit: string; orgUnitLevel: number }
  orgUnits: Record<string, string>
  tables: MappedTable[]
  removal: { withdrawn: 'delete-owned-unchanged'; newlySuppressed: 'delete-owned-unchanged' }
  limits: { valuesPerPeriod: number }
}

// One DHIS2 aggregate data value key: data element, period, organisation unit,
// category option combination and attribute option combination.
export type TargetKey = readonly [string, string, string, string, string]
// A value to deliver, or null where the release withholds the cell.
export type Desired = Map<string, string | null>

export type ReleaseHeader = {
  dataset: string
  period: string
  version: number
  status: string
  definitionDigest: string
  contentDigest?: string
  packageDigest: string
  withdrawal?: unknown
}

type Cell = { period: string; dimensions: Record<string, string>; measure: string; value: unknown; status: string }
type StatisticsTable = { id: string; dimensions: string[]; cells: Cell[] }
export type StatisticsDocument = {
  format: string
  dataset: { id: string; unitType: string; granularity: string; definitionDigest: string; measures?: { id: string }[] }
  periods: { code: string }[]
  dimensions: { field: string; codes: string[] }[]
  tables: StatisticsTable[]
  release?: { period: string; version: number; status: string; packageDigest: string }
  disclosure?: { method?: unknown; minimumCount?: unknown; roundingBase?: unknown; contributor?: unknown }
}

/** A refusal of the mapping or of a release, by a fixed value-free code. */
export class PublishRefusal extends Error {
  readonly code: string
  constructor(code: string, message: string) {
    super(message)
    this.name = 'PublishRefusal'
    this.code = code
  }
}

const uid = /^[A-Za-z][A-Za-z0-9]{10}$/u
const code = /^[A-Za-z0-9_-]{1,64}$/u
const month = /^([0-9]{4})-(0[1-9]|1[0-2])$/u

function refuse(code: string, message: string): never {
  throw new PublishRefusal(code, message)
}

export function object(value: unknown, keys: readonly string[], where: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) refuse('mapping-invalid', where + ' must be an object.')
  const record = value as Record<string, unknown>
  for (const key of Object.keys(record)) {
    if (!keys.includes(key)) refuse('mapping-invalid', where + ' has an unknown member ' + JSON.stringify(key) + '.')
  }
  for (const key of keys) {
    if (!Object.hasOwn(record, key)) refuse('mapping-invalid', where + ' needs ' + key + '.')
  }
  return record
}

function text(value: unknown, pattern: RegExp, where: string): string {
  if (typeof value !== 'string' || !pattern.test(value)) refuse('mapping-invalid', where + ' is not valid.')
  return value
}

function uids(value: unknown, where: string): Record<string, string> {
  const record = object(value, Object.keys((value ?? {}) as object), where)
  const entries = Object.entries(record).map(([key, entry]) => [key, text(entry, uid, where + '.' + key)] as const)
  if (new Set(entries.map(([, entry]) => entry)).size !== entries.length) {
    refuse('colliding-key', where + ' maps two keys to one DHIS2 identifier.')
  }
  return Object.fromEntries(entries)
}

/** Accepts an https origin, or http on a numeric loopback address for a local test double. */
export function approvedOrigin(value: unknown): string {
  let url: URL
  try {
    url = new URL(String(value))
  } catch {
    return refuse('destination-not-approved', 'The DHIS2 address is not a URL.')
  }
  const loopback = url.hostname === '127.0.0.1' || url.hostname === '[::1]'
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) || url.origin + '/' !== url.href
    || url.username || url.password) {
    refuse('destination-not-approved', 'The DHIS2 address must be an https origin without a path.')
  }
  return url.origin
}

function validCode(value: string): boolean {
  return code.test(value) && (!value.startsWith('_') || value === unknown)
}

function parseTableDimensions(value: unknown, where: string): { table: string; dimensions: string[] } {
  if (typeof value !== 'string' || !value) refuse('mapping-invalid', where + ' must name a table.')
  if (value === totalTable) return { table: totalTable, dimensions: [] }
  const dimensions = value.split('.')
  if (dimensions.some(part => !code.test(part) || part.startsWith('_')) || new Set(dimensions).size !== dimensions.length) {
    refuse('mapping-invalid', where + ' is not a valid table identifier.')
  }
  return { table: value, dimensions }
}

function isCoarser(one: readonly string[], other: readonly string[]): boolean {
  const otherSet = new Set(other)
  return one.length < other.length && one.every(field => otherSet.has(field))
}

function validContributor(value: unknown): boolean {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const contributor = value as Record<string, unknown>
  const keys = Object.keys(contributor)
  if (contributor.type === 'each-record') return keys.length === 1
  if (contributor.type === 'field') {
    return keys.length === 2 && typeof contributor.field === 'string' && contributor.field.trim().length > 0
  }
  return false
}

/** Checks the owner's mapping file whole and returns it typed. */
export function checkMapping(raw: unknown, mode: 'release' | 'exact' = 'release'): Mapping {
  const top = object(raw, ['revision', 'source', 'recipient', 'disclosure', 'grain', 'orgUnits', 'tables', 'removal', 'limits'], 'mapping')
  const revision = text(top.revision, /^[A-Za-z0-9._-]{1,64}$/u, 'revision')
  const source = object(top.source, ['dataset', 'definitionDigest', 'granularity'], 'source')
  const recipient = object(top.recipient, ['name', 'origin', 'version', 'dataSet', 'attributeOptionCombo'], 'recipient')
  const disclosure = object(top.disclosure, mode === 'exact' ? ['method'] : ['method', 'minimumCount', 'roundingBase'], 'disclosure')
  const grain = object(top.grain, ['orgUnit', 'orgUnitLevel'], 'grain')
  const removal = object(top.removal, ['withdrawn', 'newlySuppressed'], 'removal')
  const limits = object(top.limits, ['valuesPerPeriod'], 'limits')
  if (source.granularity !== 'month') refuse('mapping-invalid', 'source.granularity must be month.')
  if (removal.withdrawn !== 'delete-owned-unchanged' || removal.newlySuppressed !== 'delete-owned-unchanged') {
    refuse('mapping-invalid', 'removal supports only delete-owned-unchanged.')
  }
  const valuesPerPeriod = limits.valuesPerPeriod
  if (!Number.isSafeInteger(valuesPerPeriod) || (valuesPerPeriod as number) < 1 || (valuesPerPeriod as number) > maximumValuesPerPeriod) {
    refuse('mapping-invalid', 'limits.valuesPerPeriod must be an integer from 1 to ' + maximumValuesPerPeriod + '.')
  }
  if (mode === 'exact' ? disclosure.method !== 'restricted-exact' : disclosure.method !== 'minimum-count-and-rounding') {
    refuse('mapping-invalid', 'The disclosure method does not match this deployment.')
  }
  if (mode === 'release') for (const key of ['minimumCount', 'roundingBase'] as const) {
    if (!Number.isSafeInteger(disclosure[key])) refuse('mapping-invalid', 'disclosure.' + key + ' must be an integer.')
  }
  if (typeof recipient.name !== 'string' || !recipient.name.trim() || recipient.name.length > 160) {
    refuse('mapping-invalid', 'recipient.name must name the destination.')
  }

  const orgUnit = text(grain.orgUnit, code, 'grain.orgUnit')
  const orgUnitLevel = grain.orgUnitLevel
  if (typeof orgUnitLevel !== 'number' || !Number.isSafeInteger(orgUnitLevel) || orgUnitLevel < 1) {
    refuse('mapping-invalid', 'grain.orgUnitLevel must be a positive integer.')
  }
  if (orgUnit.startsWith('_')) refuse('mapping-invalid', 'grain.orgUnit cannot start with an underscore.')

  const orgUnits = uids(top.orgUnits, 'orgUnits')
  if (Object.keys(orgUnits).length === 0) refuse('mapping-invalid', 'orgUnits maps no district.')
  if (Object.keys(orgUnits).some(entry => !validCode(entry))) {
    refuse('mapping-invalid', 'orgUnits keys must be valid vocabulary codes.')
  }

  if (!Array.isArray(top.tables) || top.tables.length === 0) refuse('mapping-invalid', 'tables maps no table.')
  const tables: MappedTable[] = []
  for (let index = 0; index < top.tables.length; index++) {
    const where = 'tables[' + index + ']'
    const entry = object(top.tables[index], ['table', 'measure', 'dataElement', 'categoryOptionCombos'], where)
    const { table, dimensions } = parseTableDimensions(entry.table, where + '.table')
    // DHIS2 adds child organisation units into their parents, so a table that
    // omits the organisation-unit dimension (such as `_total` or `sex`) cannot
    // be delivered.
    if (!dimensions.includes(orgUnit)) {
      refuse('double-counting', where + '.table omits the organisation-unit dimension.')
    }
    const categories = dimensions.filter(field => field !== orgUnit)
    const measure = text(entry.measure, /^[a-z][a-z0-9_-]{0,63}$/u, where + '.measure')
    const dataElement = text(entry.dataElement, uid, where + '.dataElement')
    const combos = uids(entry.categoryOptionCombos, where + '.categoryOptionCombos')
    const comboKeys = Object.keys(combos)
    if (comboKeys.length === 0) refuse('mapping-invalid', where + ' maps no category option combination.')
    for (const comboKey of comboKeys) {
      if (categories.length === 0) {
        if (comboKey !== '') refuse('mapping-invalid', where + ' maps a table with no category dimensions and must use the empty key.')
      } else {
        const tuple = comboKey.split(',')
        if (tuple.length !== categories.length || tuple.some(part => !validCode(part))) {
          refuse('mapping-invalid', where + ' keys list one code per category, separated by commas.')
        }
      }
    }
    tables.push({ table, dimensions, measure, dataElement, categoryOptionCombos: combos })
  }

  // One data element maps to one table of the release. Sending a table beside
  // a coarser table (or another table) of the same measure to one data element
  // makes DHIS2 add the same records twice.
  for (let i = 0; i < tables.length; i++) {
    for (let j = i + 1; j < tables.length; j++) {
      const one = tables[i]
      const other = tables[j]
      if (one.dataElement !== other.dataElement) continue
      if (one.measure !== other.measure) {
        refuse('colliding-key', 'Two measures map to one data element.')
      }
      if (one.table === other.table) {
        refuse('colliding-key', 'The same table and measure map twice to one data element.')
      }
      if (isCoarser(one.dimensions, other.dimensions) || isCoarser(other.dimensions, one.dimensions)) {
        refuse('double-counting', 'A data element cannot receive both a table and a coarser table of the same measure.')
      }
      refuse('double-counting', 'A data element can receive only one table of a measure.')
    }
  }

  return {
    revision,
    source: {
      dataset: text(source.dataset, code, 'source.dataset'),
      definitionDigest: text(source.definitionDigest, /^sha256:[0-9a-f]{64}$/u, 'source.definitionDigest'),
      granularity: 'month',
    },
    recipient: {
      name: recipient.name as string,
      origin: approvedOrigin(recipient.origin),
      version: text(recipient.version, /^2\.[0-9]{2}(?:\.[0-9]+){0,2}$/u, 'recipient.version'),
      dataSet: text(recipient.dataSet, uid, 'recipient.dataSet'),
      attributeOptionCombo: text(recipient.attributeOptionCombo, uid, 'recipient.attributeOptionCombo'),
    },
    disclosure: mode === 'exact' ? { method: 'restricted-exact' } : {
      method: text(disclosure.method, /^[a-z-]{1,64}$/u, 'disclosure.method'),
      minimumCount: disclosure.minimumCount as number,
      roundingBase: disclosure.roundingBase as number,
    },
    grain: { orgUnit, orgUnitLevel },
    orgUnits,
    tables,
    removal: { withdrawn: 'delete-owned-unchanged', newlySuppressed: 'delete-owned-unchanged' },
    limits: { valuesPerPeriod: valuesPerPeriod as number },
  }
}

/** The DHIS2 monthly period for a BReg month, such as 202603 for 2026-03. */
export function dhis2Period(period: string): string {
  const match = month.exec(period)
  if (!match) refuse('period-invalid', 'The release period is not a month.')
  return match[1] + match[2]
}

export function keyText(key: TargetKey): string {
  return key.join('|')
}

export function keyParts(text: string): TargetKey {
  const parts = text.split('|')
  if (parts.length !== 5) throw new PublishRefusal('receipt-invalid', 'A receipt holds a malformed target key.')
  return parts as unknown as TargetKey
}

/**
 * The RFC 8785 canonical JSON of a parsed document. BReg names a stored release
 * by the SHA-256 of these bytes. Sorting by UTF-16 code units and
 * JSON.stringify's strings and numbers are the scheme's own rules.
 */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']'
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>
    return '{' + Object.keys(record).sort().map(name => JSON.stringify(name) + ':' + canonicalJson(record[name])).join(',') + '}'
  }
  if (typeof value === 'number' && !Number.isSafeInteger(value)) refuse('content-mismatch', 'The document holds a number outside the release shape.')
  return JSON.stringify(value)
}

export async function contentDigest(document: unknown): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalJson(document))))
  return 'sha256:' + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

/**
 * Checks that a pinned document is the release its header names: format,
 * source, definition, period, version, final status, package, the content
 * digest of the document itself, and the disclosure rule the owner approved.
 */
export async function checkRelease(mapping: Mapping, header: ReleaseHeader, data: unknown): Promise<StatisticsDocument> {
  const document = data as StatisticsDocument
  if (document?.format !== statisticsFormat) {
    refuse('content-mismatch', 'The release document format is not the v2 statistics format.')
  }
  if (header.dataset !== mapping.source.dataset || document?.dataset?.id !== mapping.source.dataset) {
    refuse('source-mismatch', 'The release is not from the mapped dataset.')
  }
  if (header.definitionDigest !== mapping.source.definitionDigest
    || document.dataset.definitionDigest !== mapping.source.definitionDigest) {
    refuse('definition-drift', 'The release definition is not the one the mapping pins.')
  }
  if (document.dataset.granularity !== 'month') refuse('source-mismatch', 'The release is not monthly.')
  if (typeof document.dataset.unitType !== 'string' || !document.dataset.unitType) {
    refuse('content-mismatch', 'The release does not state a unitType.')
  }
  if (!Array.isArray(document.tables) || document.tables.length === 0) {
    refuse('content-mismatch', 'The release carries no tables.')
  }
  const release = document.release
  if (header.status !== 'final' || !release || release.status !== 'final' || release.period !== header.period
    || release.version !== header.version || release.packageDigest !== header.packageDigest) {
    refuse('release-mismatch', 'The document is not the final release version its header names.')
  }
  // A stored release states no digest of itself: its header names it by the
  // digest of its canonical bytes, and a withdrawn header names none.
  const period = document.periods?.length === 1 ? document.periods[0] : undefined
  if (!period || period.code !== header.period || !header.contentDigest || await contentDigest(document) !== header.contentDigest) {
    refuse('content-mismatch', 'The document content is not the content its header names.')
  }
  const disclosure = document.disclosure
  if (!disclosure || disclosure.method !== mapping.disclosure.method
    || disclosure.minimumCount !== mapping.disclosure.minimumCount || disclosure.roundingBase !== mapping.disclosure.roundingBase) {
    refuse('disclosure-mismatch', 'The release disclosure rule is not the one the mapping approves.')
  }
  if (disclosure.method === 'minimum-count-and-rounding' && !validContributor(disclosure.contributor)) {
    refuse('disclosure-mismatch', 'The release disclosure rule does not state a valid contributor.')
  }
  return document
}

/**
 * The DHIS2 values one checked release yields under the mapping. A withheld
 * cell gives null and is never a number. Unmapped detail, an unmapped unknown
 * holding anything but an exact zero, a missing cell, or two cells on one
 * target key refuse the release.
 */
export function desiredValues(mapping: Mapping, document: StatisticsDocument): Desired {
  const { grain } = mapping
  const period = document.periods[0].code
  const pe = dhis2Period(period)
  const aoc = mapping.recipient.attributeOptionCombo
  const declared = new Map(document.dimensions.map(dimension => [dimension.field, dimension.codes]))
  if (!declared.has(grain.orgUnit)) {
    refuse('unmapped-key', 'The release does not carry the mapped organisation-unit dimension.')
  }
  // Every non-unknown district declared by the release must be mapped. An
  // unknown `_U` is left to the per-cell rule below.
  for (const district of declared.get(grain.orgUnit) ?? []) {
    if (district === unknown) continue
    if (!Object.hasOwn(mapping.orgUnits, district)) refuse('unmapped-key', 'A release district has no organisation unit.')
  }
  const released = new Set(document.dataset.measures?.map(measure => measure.id) ?? [])
  for (const entry of mapping.tables) {
    if (!released.has(entry.measure)) refuse('unmapped-key', 'A mapped measure is not in the release.')
  }

  const tablesById = new Map<string, StatisticsTable>()
  for (const table of document.tables) {
    if (typeof table?.id !== 'string' || !Array.isArray(table.dimensions) || !Array.isArray(table.cells) || tablesById.has(table.id)) {
      refuse('content-mismatch', 'The release tables are malformed.')
    }
    const expectedId = table.dimensions.length === 0 ? totalTable : table.dimensions.join('.')
    if (table.id !== expectedId) {
      refuse('content-mismatch', 'A release table identifier does not match its dimensions.')
    }
    tablesById.set(table.id, table)
  }

  const desired: Desired = new Map()
  const seen = new Set<string>()
  const present = (field: string, value: string) => (declared.get(field) ?? []).includes(value)

  for (const entry of mapping.tables) {
    const table = tablesById.get(entry.table)
    if (!table) refuse('unmapped-key', 'A mapped table is not in the release.')
    if (table.dimensions.length !== entry.dimensions.length
      || table.dimensions.some((field, index) => field !== entry.dimensions[index] || !declared.has(field))) {
      refuse('unmapped-key', 'The release table dimensions are not the ones the mapping names.')
    }
    const categories = entry.dimensions.filter(field => field !== grain.orgUnit)
    for (const cell of table.cells) {
      if (cell.measure !== entry.measure) continue
      if (cell.period !== period) refuse('content-mismatch', 'A cell lies outside the release period.')
      const dimensions = cell.dimensions ?? {}
      if (Object.keys(dimensions).length !== entry.dimensions.length
        || entry.dimensions.some(field => typeof dimensions[field] !== 'string')) {
        refuse('content-mismatch', 'A cell does not carry the table dimensions.')
      }
      const district = dimensions[grain.orgUnit]
      const tuple = categories.map(field => dimensions[field])
      const tupleKey = tuple.join(',')
      const orgUnit = Object.hasOwn(mapping.orgUnits, district) ? mapping.orgUnits[district] : undefined
      const combo = Object.hasOwn(entry.categoryOptionCombos, tupleKey) ? entry.categoryOptionCombos[tupleKey] : undefined
      const withheld = cell.status === 'suppressed' || cell.status === 'not-applicable'
      const stated = cell.status === 'exact' || cell.status === 'rounded'
      if ((withheld && cell.value !== null) || (stated && (!Number.isSafeInteger(cell.value) || (cell.value as number) < 0))
        || (!withheld && !stated)) {
        refuse('invalid-cell', 'A cell has a value its status does not allow.')
      }
      if (orgUnit === undefined || combo === undefined) {
        const isUnknown = district === unknown || tuple.includes(unknown)
        // An unknown holding records would vanish from every DHIS2 total; only an
        // exact zero can be left out without changing what DHIS2 shows.
        if (isUnknown && !(cell.status === 'exact' && cell.value === 0)) {
          refuse('ambiguous-unknown', 'Records of unknown district or category have no mapped destination.')
        }
        if (isUnknown) continue
        refuse('unmapped-key', 'A release cell has no category option combination.')
      }
      const key = keyText([entry.dataElement, pe, orgUnit, combo, aoc])
      if (seen.has(key)) refuse('colliding-key', 'Two release cells map to one DHIS2 value.')
      seen.add(key)
      desired.set(key, stated ? String(cell.value) : null)
    }

    // Every mapped district and combination the release declares needs its cell:
    // a missing cell is never read as zero.
    for (const [district, orgUnit] of Object.entries(mapping.orgUnits)) {
      if (!present(grain.orgUnit, district)) continue
      for (const [tupleKey, combo] of Object.entries(entry.categoryOptionCombos)) {
        const tuple = categories.length ? tupleKey.split(',') : []
        if (tuple.some((value, index) => !present(categories[index], value))) continue
        if (!desired.has(keyText([entry.dataElement, pe, orgUnit, combo, aoc]))) {
          refuse('missing-cell', 'The release lacks a mapped cell.')
        }
      }
    }
  }
  if (desired.size > mapping.limits.valuesPerPeriod) refuse('too-many-values', 'The release maps more values than one import may carry.')
  return desired
}
