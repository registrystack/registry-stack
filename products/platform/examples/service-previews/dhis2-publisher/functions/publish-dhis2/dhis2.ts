// A bounded DHIS2 Web API client for aggregate data values: target checks,
// synchronous imports with an explicit strategy, and scoped reads. It never
// forces an import, skips audit or reads more than one data set and period.
import { keyParts, keyText, PublishRefusal, type Mapping } from './mapping.ts'

export type ImportStrategy = 'CREATE_AND_UPDATE' | 'DELETE'
export type ImportResult =
  | { kind: 'success'; imported: number; updated: number; deleted: number; ignored: 0; conflicts: 0 }
  | { kind: 'refused'; imported: number; updated: number; deleted: number; ignored: number; conflicts: number; codes: string[] }
  | { kind: 'unknown' }
export type StoredValue = { value: string | null; storedBy: string; deleted: boolean }

const requestTimeoutMs = 30_000
const maximumAnswerBytes = 4 * 1024 * 1024
const errorCode = /^E[0-9]{4}$/u

function count(value: unknown): number | undefined {
  return Number.isSafeInteger(value) && (value as number) >= 0 ? value as number : undefined
}

/**
 * Reads a DHIS2 import summary, bare or inside the web message newer versions
 * send. Success needs status SUCCESS with no conflict and nothing ignored, even
 * on HTTP 200. A conflict or an ignored value is a refusal, though DHIS2 may
 * have imported the rest. Anything unreadable is an unknown outcome.
 */
export function parseImportSummary(status: number, body: unknown): ImportResult {
  if (status >= 500 || status < 200) return { kind: 'unknown' }
  const message = body as { response?: { responseType?: unknown } } | null
  const summary = (message?.response?.responseType === 'ImportSummary' ? message.response : body) as {
    responseType?: unknown; status?: unknown; importCount?: Record<string, unknown>; conflicts?: unknown
  } | null
  if (status !== 200 && status !== 409) {
    // DHIS2 refuses these before importing anything.
    return [400, 401, 403, 404, 413, 415].includes(status) && summary?.responseType !== 'ImportSummary'
      ? { kind: 'refused', imported: 0, updated: 0, deleted: 0, ignored: 0, conflicts: 0, codes: ['http-' + status] }
      : { kind: 'unknown' }
  }
  if (!summary || summary.responseType !== 'ImportSummary' || !summary.importCount) return { kind: 'unknown' }
  const imported = count(summary.importCount.imported)
  const updated = count(summary.importCount.updated)
  const ignored = count(summary.importCount.ignored)
  const deleted = count(summary.importCount.deleted)
  const conflicts = summary.conflicts === undefined ? [] : summary.conflicts
  if (imported === undefined || updated === undefined || ignored === undefined || deleted === undefined
    || !Array.isArray(conflicts) || typeof summary.status !== 'string') {
    return { kind: 'unknown' }
  }
  if (summary.status === 'SUCCESS' && conflicts.length === 0 && ignored === 0 && status === 200) {
    return { kind: 'success', imported, updated, deleted, ignored: 0, conflicts: 0 }
  }
  // Only the error codes leave this function; a conflict's value and object
  // text can carry data.
  const codes = [...new Set(conflicts.map(conflict => (conflict as { errorCode?: unknown })?.errorCode)
    .filter((code): code is string => typeof code === 'string' && errorCode.test(code)))].sort()
  return { kind: 'refused', imported, updated, deleted, ignored, conflicts: conflicts.length, codes }
}

type DataSetMetadata = {
  access?: { data?: { read?: boolean; write?: boolean } }
  periodType?: unknown
  organisationUnits?: { id?: unknown; level?: unknown }[]
  categoryCombo?: { categoryOptionCombos?: { id?: unknown }[] }
  dataSetElements?: {
    dataElement?: {
      id?: unknown; valueType?: unknown; zeroIsSignificant?: unknown; aggregationType?: unknown
      categoryCombo?: { categoryOptionCombos?: { id?: unknown }[] }
    }
    categoryCombo?: { categoryOptionCombos?: { id?: unknown }[] }
  }[]
}

const ids = (list: { id?: unknown }[] | undefined) => new Set((list ?? []).map(entry => entry.id))
const integerTypes = new Set(['INTEGER_ZERO_OR_POSITIVE', 'INTEGER', 'NUMBER'])

/**
 * Checks the destination before any write: the pinned DHIS2 version, a
 * monthly data set holding every mapped organisation unit and data element,
 * each mapped combination under the element's effective category combination
 * (a data set override wins), integer values with zero stored, summed
 * aggregation, and the attribute option combination.
 */
export function checkTarget(mapping: Mapping, version: unknown, metadata: unknown): void {
  const pinned = mapping.recipient.version
  const series = /^2\.[0-9]{2}$/u.test(pinned)
  if (typeof version !== 'string' || (version !== pinned && !(series && (version.startsWith(pinned + '.') || version.startsWith(pinned + '-'))))) {
    throw new PublishRefusal('target-version', 'The DHIS2 version is not the one the mapping pins.')
  }
  const dataSet = metadata as DataSetMetadata
  if (dataSet?.periodType !== 'Monthly') throw new PublishRefusal('target-period-type', 'The DHIS2 data set is not monthly.')
  if (dataSet.access?.data?.read !== true || dataSet.access.data.write !== true) {
    throw new PublishRefusal('target-authority', 'The account needs read and write access to the data set values.')
  }
  const units = new Map(dataSet.organisationUnits?.map(unit => [unit.id, unit.level]))
  for (const unit of Object.values(mapping.orgUnits)) {
    if (!units.has(unit)) throw new PublishRefusal('target-org-unit', 'A mapped organisation unit is not assigned to the data set.')
    if (units.get(unit) !== mapping.grain.orgUnitLevel) {
      throw new PublishRefusal('target-org-unit-level', 'A mapped organisation unit is not at the approved level.')
    }
  }
  if (!ids(dataSet.categoryCombo?.categoryOptionCombos).has(mapping.recipient.attributeOptionCombo)) {
    throw new PublishRefusal('target-attribute-option-combo', 'The attribute option combination is not the data set\'s.')
  }
  for (const table of mapping.tables) {
    const member = dataSet.dataSetElements?.find(entry => entry.dataElement?.id === table.dataElement)
    const element = member?.dataElement
    if (!member || !element) throw new PublishRefusal('target-data-element', 'A mapped data element is not in the data set.')
    if (typeof element.valueType !== 'string' || !integerTypes.has(element.valueType)) {
      throw new PublishRefusal('target-value-type', 'A mapped data element does not hold zero or positive integers.')
    }
    if (element.zeroIsSignificant !== true) {
      throw new PublishRefusal('target-zero-storage', 'A mapped data element would discard a real zero.')
    }
    if (element.aggregationType !== 'SUM') throw new PublishRefusal('target-aggregation', 'A mapped data element does not sum.')
    const combos = ids((member.categoryCombo ?? element.categoryCombo)?.categoryOptionCombos)
    if (Object.values(table.categoryOptionCombos).some(combo => !combos.has(combo))) {
      throw new PublishRefusal('target-category-option-combo', 'A mapped combination is not in the effective category combination.')
    }
  }
}

/** The answer's text, read chunk by chunk and refused once it passes the byte cap. */
async function readCapped(response: Response): Promise<string> {
  const reader = response.body?.getReader()
  if (!reader) return ''
  const chunks: Uint8Array[] = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.byteLength
    if (size > maximumAnswerBytes) {
      await reader.cancel()
      throw new PublishRefusal('target-answer-too-large', 'DHIS2 sent a larger answer than the publisher reads.')
    }
    chunks.push(value)
  }
  const bytes = new Uint8Array(size)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  return new TextDecoder().decode(bytes)
}

export class Dhis2Client {
  readonly #origin: string
  readonly #token: string
  readonly #fetch: typeof fetch
  readonly #signal: AbortSignal

  constructor(origin: string, token: string, fetchImpl: typeof fetch, signal: AbortSignal) {
    if (!token) throw new PublishRefusal('destination-credential', 'The DHIS2 token is not set.')
    this.#origin = origin
    this.#token = token
    this.#fetch = fetchImpl
    this.#signal = signal
  }

  async #send(method: string, path: string, query: URLSearchParams, body?: unknown): Promise<{ status: number; data: unknown }> {
    const url = new URL(path, this.#origin)
    url.search = query.toString()
    const response = await this.#fetch(url, {
      method,
      redirect: 'error',
      signal: AbortSignal.any([this.#signal, AbortSignal.timeout(requestTimeoutMs)]),
      headers: {
        accept: 'application/json',
        authorization: 'ApiToken ' + this.#token,
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    const declared = Number(response.headers.get('content-length') ?? 0)
    if (declared > maximumAnswerBytes) {
      await response.body?.cancel()
      throw new PublishRefusal('target-answer-too-large', 'DHIS2 sent a larger answer than the publisher reads.')
    }
    const text = await readCapped(response)
    let data: unknown = null
    try {
      data = text ? JSON.parse(text) : null
    } catch {
      data = null
    }
    return { status: response.status, data }
  }

  async #read(path: string, query: URLSearchParams): Promise<unknown> {
    const { status, data } = await this.#send('GET', path, query)
    if (status !== 200 || data === null) {
      throw new PublishRefusal(status === 401 || status === 403 ? 'target-authority' : 'target-unavailable',
        'A DHIS2 read did not succeed.')
    }
    return data
  }

  async version(): Promise<unknown> {
    return (await this.#read('/api/system/info', new URLSearchParams({ fields: 'version' })) as { version?: unknown }).version
  }

  /** The account the token acts as, which DHIS2 records as storedBy. */
  async username(): Promise<string> {
    const { username } = await this.#read('/api/me', new URLSearchParams({ fields: 'username' })) as { username?: unknown }
    if (typeof username !== 'string' || !username) throw new PublishRefusal('target-authority', 'DHIS2 named no account for the token.')
    return username
  }

  async dataSet(uid: string): Promise<unknown> {
    const combos = 'categoryCombo[categoryOptionCombos[id]]'
    return this.#read('/api/dataSets/' + uid, new URLSearchParams({
      fields: 'access[data[read,write]],periodType,organisationUnits[id,level],' + combos + ',dataSetElements[' + combos +
        ',dataElement[id,valueType,zeroIsSignificant,aggregationType,' + combos + ']]',
    }))
  }

  /** The values one period of the data set holds for the mapped units, keyed by their five-part target key. */
  async values(mapping: Mapping, period: string, includeDeleted = false): Promise<Map<string, StoredValue>> {
    const query = new URLSearchParams({
      dataSet: mapping.recipient.dataSet, period, attributeOptionCombo: mapping.recipient.attributeOptionCombo,
      ...(includeDeleted ? { includeDeleted: 'true' } : {}),
    })
    for (const unit of Object.values(mapping.orgUnits)) query.append('orgUnit', unit)
    const data = await this.#read('/api/dataValueSets', query) as { dataValues?: unknown }
    const rows = data.dataValues ?? []
    if (!Array.isArray(rows)) throw new PublishRefusal('target-unavailable', 'DHIS2 sent an unreadable value set.')
    const elements = new Set(mapping.tables.map(table => table.dataElement))
    const stored = new Map<string, StoredValue>()
    for (const row of rows as Record<string, unknown>[]) {
      const parts = [row.dataElement, row.period, row.orgUnit, row.categoryOptionCombo, row.attributeOptionCombo]
      // DHIS2 2.42 clears the value on a soft deletion.
      const deleted = row.deleted === true
      if (parts.some(part => typeof part !== 'string') || (deleted && !includeDeleted)
        || (typeof row.value !== 'string' && !(deleted && row.value === null))) {
        throw new PublishRefusal('target-unavailable', 'DHIS2 sent an unreadable data value.')
      }
      // Values of other data elements in the data set are not the publisher's.
      if (!elements.has(row.dataElement as string) || row.period !== period
        || row.attributeOptionCombo !== mapping.recipient.attributeOptionCombo) continue
      stored.set(keyText(parts as unknown as [string, string, string, string, string]), {
        value: row.value, storedBy: typeof row.storedBy === 'string' ? row.storedBy : '', deleted,
      })
    }
    return stored
  }

  /** One synchronous import. A transport failure after sending is an unknown outcome. */
  async importValues(mapping: Mapping, values: Map<string, string | null>, strategy: ImportStrategy, dryRun: boolean): Promise<ImportResult> {
    const dataValues = [...values].map(([key, value]) => {
      const [dataElement, period, orgUnit, categoryOptionCombo, attributeOptionCombo] = keyParts(key)
      return { dataElement, period, orgUnit, categoryOptionCombo, attributeOptionCombo, ...(value === null ? {} : { value }) }
    })
    const query = new URLSearchParams({
      importStrategy: strategy, dryRun: String(dryRun), async: 'false', idScheme: 'UID',
    })
    let answer: { status: number; data: unknown }
    try {
      answer = await this.#send('POST', '/api/dataValueSets', query, { dataSet: mapping.recipient.dataSet, dataValues })
    } catch (error) {
      if (error instanceof PublishRefusal) throw error
      return { kind: 'unknown' }
    }
    return parseImportSummary(answer.status, answer.data)
  }
}
