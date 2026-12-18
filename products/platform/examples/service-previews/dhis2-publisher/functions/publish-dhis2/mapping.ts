// The owner's mapping from one BReg statistical dataset to one DHIS2 data set,
// and the rules that turn one pinned final release into DHIS2 data values.
// Every refusal carries a fixed code and never a statistical value.

export const total = '_T'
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

export type Measure = { dataElement: string; categoryOptionCombos: Record<string, string> }
export type Mapping = {
  revision: string
  source: { dataset: string; definitionDigest: string; granularity: 'month' }
  recipient: { name: string; origin: string; version: string; dataSet: string; attributeOptionCombo: string }
  disclosure: { method: string; minimumCount: number; roundingBase: number }
  grain: { orgUnit: string; categories: string[]; totalOnly: string[] }
  orgUnits: Record<string, string>
  measures: Record<string, Measure>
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
type StatisticsDocument = {
  dataset: { id: string; granularity: string; definitionDigest: string; measures?: { id: string }[] }
  periods: { code: string }[]
  dimensions: { field: string; codes: string[] }[]
  cells: Cell[]
  release?: { period: string; version: number; status: string; packageDigest: string }
  disclosure?: { method?: unknown; minimumCount?: unknown; roundingBase?: unknown }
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

function object(value: unknown, keys: readonly string[], where: string): Record<string, unknown> {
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

function codes(value: unknown, where: string): string[] {
  if (!Array.isArray(value)) refuse('mapping-invalid', where + ' must be a list.')
  return value.map((entry, index) => text(entry, code, where + '[' + index + ']'))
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

// A detail tuple is covered by a total tuple that matches it at every position
// where the total is not `_T`. Delivering both makes DHIS2 add them twice.
function covers(totalTuple: string[], detail: string[]): boolean {
  return totalTuple.some(part => part === total) && totalTuple.every((part, index) =>
    part === total || part === detail[index]) && totalTuple.join(',') !== detail.join(',')
}

/** Checks the owner's mapping file whole and returns it typed. */
export function checkMapping(raw: unknown): Mapping {
  const top = object(raw, ['revision', 'source', 'recipient', 'disclosure', 'grain', 'orgUnits', 'measures', 'removal', 'limits'], 'mapping')
  const revision = text(top.revision, /^[A-Za-z0-9._-]{1,64}$/u, 'revision')
  const source = object(top.source, ['dataset', 'definitionDigest', 'granularity'], 'source')
  const recipient = object(top.recipient, ['name', 'origin', 'version', 'dataSet', 'attributeOptionCombo'], 'recipient')
  const disclosure = object(top.disclosure, ['method', 'minimumCount', 'roundingBase'], 'disclosure')
  const grain = object(top.grain, ['orgUnit', 'categories', 'totalOnly'], 'grain')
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
  for (const key of ['minimumCount', 'roundingBase'] as const) {
    if (!Number.isSafeInteger(disclosure[key])) refuse('mapping-invalid', 'disclosure.' + key + ' must be an integer.')
  }
  if (typeof recipient.name !== 'string' || !recipient.name.trim() || recipient.name.length > 160) {
    refuse('mapping-invalid', 'recipient.name must name the destination.')
  }

  const orgUnit = text(grain.orgUnit, code, 'grain.orgUnit')
  const categories = codes(grain.categories, 'grain.categories')
  const totalOnly = codes(grain.totalOnly, 'grain.totalOnly')
  const fields = [orgUnit, ...categories, ...totalOnly]
  if (new Set(fields).size !== fields.length) refuse('mapping-invalid', 'grain names a dimension twice.')

  const orgUnits = uids(top.orgUnits, 'orgUnits')
  // DHIS2 adds child organisation units into their parents, so a district total
  // delivered beside its districts would count twice.
  if (Object.hasOwn(orgUnits, total)) refuse('double-counting', 'orgUnits cannot map the district total.')
  if (Object.keys(orgUnits).length === 0) refuse('mapping-invalid', 'orgUnits maps no district.')

  const measureEntries = Object.entries(object(top.measures, Object.keys((top.measures ?? {}) as object), 'measures'))
  if (measureEntries.length === 0) refuse('mapping-invalid', 'measures maps no measure.')
  const measures: Record<string, Measure> = {}
  for (const [id, entry] of measureEntries) {
    text(id, /^[a-z][a-z0-9_-]{0,63}$/u, 'measures key')
    const measure = object(entry, ['dataElement', 'categoryOptionCombos'], 'measures.' + id)
    const combos = uids(measure.categoryOptionCombos, 'measures.' + id + '.categoryOptionCombos')
    const tuples = Object.keys(combos).map(key => categories.length === 0 ? [] : key.split(','))
    if (tuples.length === 0) refuse('mapping-invalid', 'measures.' + id + ' maps no category option combination.')
    for (const tuple of tuples) {
      if (tuple.length !== categories.length || tuple.some(part => !code.test(part))) {
        refuse('mapping-invalid', 'measures.' + id + ' keys list one code per category, separated by commas.')
      }
    }
    for (const totalTuple of tuples) {
      if (tuples.some(detail => covers(totalTuple, detail))) {
        refuse('double-counting', 'measures.' + id + ' maps a total and the detail it adds up.')
      }
    }
    measures[id] = { dataElement: text(measure.dataElement, uid, 'measures.' + id + '.dataElement'), categoryOptionCombos: combos }
  }
  const elements = Object.values(measures).map(measure => measure.dataElement)
  if (new Set(elements).size !== elements.length) refuse('colliding-key', 'Two measures map to one data element.')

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
      version: text(recipient.version, /^2\.[0-9]{2}$/u, 'recipient.version'),
      dataSet: text(recipient.dataSet, uid, 'recipient.dataSet'),
      attributeOptionCombo: text(recipient.attributeOptionCombo, uid, 'recipient.attributeOptionCombo'),
    },
    disclosure: {
      method: text(disclosure.method, /^[a-z-]{1,64}$/u, 'disclosure.method'),
      minimumCount: disclosure.minimumCount as number,
      roundingBase: disclosure.roundingBase as number,
    },
    grain: { orgUnit, categories, totalOnly },
    orgUnits,
    measures,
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

async function contentDigest(document: unknown): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalJson(document))))
  return 'sha256:' + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

/**
 * Checks that a pinned document is the release its header names: source,
 * definition, period, version, final status, package, the content digest of
 * the document itself, and the disclosure rule the owner approved.
 */
export async function checkRelease(mapping: Mapping, header: ReleaseHeader, data: unknown): Promise<StatisticsDocument> {
  const document = data as StatisticsDocument
  if (header.dataset !== mapping.source.dataset || document?.dataset?.id !== mapping.source.dataset) {
    refuse('source-mismatch', 'The release is not from the mapped dataset.')
  }
  if (header.definitionDigest !== mapping.source.definitionDigest
    || document.dataset.definitionDigest !== mapping.source.definitionDigest) {
    refuse('definition-drift', 'The release definition is not the one the mapping pins.')
  }
  if (document.dataset.granularity !== 'month') refuse('source-mismatch', 'The release is not monthly.')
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
  const fields = [grain.orgUnit, ...grain.categories, ...grain.totalOnly]
  if (declared.size !== fields.length || fields.some(field => !declared.has(field))) {
    refuse('unmapped-key', 'The release dimensions are not the ones the mapping grains.')
  }
  // BReg lists the total `_T` in every dimension's codes; the district total is
  // never mapped. An unknown `_U` is left to the per-cell rule below.
  for (const district of declared.get(grain.orgUnit) ?? []) {
    if (district === total || district === unknown) continue
    if (!Object.hasOwn(mapping.orgUnits, district)) refuse('unmapped-key', 'A release district has no organisation unit.')
  }
  const released = new Set(document.dataset.measures?.map(measure => measure.id) ?? [])
  for (const id of Object.keys(mapping.measures)) {
    if (!released.has(id)) refuse('unmapped-key', 'A mapped measure is not in the release.')
  }

  const desired: Desired = new Map()
  const seen = new Set<string>()
  for (const cell of document.cells) {
    const measure = Object.hasOwn(mapping.measures, cell.measure) ? mapping.measures[cell.measure] : undefined
    if (!measure) continue
    if (cell.period !== period) refuse('content-mismatch', 'A cell lies outside the release period.')
    const dimensions = cell.dimensions ?? {}
    if (Object.keys(dimensions).length !== fields.length || fields.some(field => typeof dimensions[field] !== 'string')) {
      refuse('content-mismatch', 'A cell does not carry the release dimensions.')
    }
    const district = dimensions[grain.orgUnit]
    if (district === total || grain.totalOnly.some(field => dimensions[field] !== total)) continue
    const tuple = grain.categories.map(field => dimensions[field])
    const tupleKey = tuple.join(',')
    const orgUnit = Object.hasOwn(mapping.orgUnits, district) ? mapping.orgUnits[district] : undefined
    const combo = Object.hasOwn(measure.categoryOptionCombos, tupleKey) ? measure.categoryOptionCombos[tupleKey] : undefined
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
      if (isUnknown || tuple.includes(total)) continue
      // Detail the mapping delivers as its total is left for that total.
      const totalled = Object.keys(measure.categoryOptionCombos).some(mapped =>
        covers(grain.categories.length ? mapped.split(',') : [], tuple))
      if (orgUnit !== undefined && totalled) continue
      refuse('unmapped-key', 'A release cell has no category option combination.')
    }
    const key = keyText([measure.dataElement, pe, orgUnit, combo, aoc])
    if (seen.has(key)) refuse('colliding-key', 'Two release cells map to one DHIS2 value.')
    seen.add(key)
    desired.set(key, stated ? String(cell.value) : null)
  }

  // Every mapped district and combination the release declares needs its cell:
  // a missing cell is never read as zero.
  const present = (field: string, value: string) => value === total || (declared.get(field) ?? []).includes(value)
  for (const measure of Object.values(mapping.measures)) {
    for (const [district, orgUnit] of Object.entries(mapping.orgUnits)) {
      if (!present(grain.orgUnit, district)) continue
      for (const [tupleKey, combo] of Object.entries(measure.categoryOptionCombos)) {
        const tuple = grain.categories.length ? tupleKey.split(',') : []
        if (tuple.some((value, index) => !present(grain.categories[index], value))) continue
        if (!desired.has(keyText([measure.dataElement, pe, orgUnit, combo, aoc]))) {
          refuse('missing-cell', 'The release lacks a mapped cell.')
        }
      }
    }
  }
  if (desired.size > mapping.limits.valuesPerPeriod) refuse('too-many-values', 'The release maps more values than one import may carry.')
  return desired
}
