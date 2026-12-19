// One store, lease and ownership protocol for either deployment.
import type { FunctionContext } from '../../generated/server.js'
import { checkTarget, Dhis2Client, type ImportResult } from './dhis2.ts'
import { dhis2Period, PublishRefusal, type Desired, type Mapping } from './mapping.ts'

// Longer than the function's 300-second timeout, so a crashed run's lease lapses.
export const leaseSeconds = 360
// The service store's limit on one entry, in bytes of JSON.
const storeEntryBytes = 65_536
const utf8 = new TextEncoder()

export type Context = FunctionContext<'publish-dhis2'>
export type Store = Context['store']['receipts']
type Action = 'deliver' | 'withdraw'
// `carried` holds values an earlier unconfirmed action stored, as the last DHIS2
// read showed them, so a later action still owns them until a read confirms
// them absent or replaced.
type Pending = {
  version: number; contentDigest: string | null; action: Action; values: Record<string, string>
  carried?: Record<string, string>
}
// What one period holds in DHIS2 on the publisher's behalf, as last confirmed.
export type Receipt = {
  period: string
  version: number
  contentDigest: string | null
  state: 'none' | 'delivered' | 'withdrawn'
  values: Record<string, string>
  pending?: Pending
}
export type PeriodOutcome = { period: string; version: number; outcome: string; code?: string; codes?: string[] }

export class Attention extends Error {
  readonly code: string
  readonly codes?: string[]
  constructor(code: string, codes?: string[]) {
    super(code)
    this.code = code
    this.codes = codes
  }
}

function refusalCodes(result: ImportResult): string[] | undefined {
  return result.kind === 'refused' ? result.codes : undefined
}

/** Every value map a receipt holds the publisher's values in. */
function ownedValues(receipt: Receipt | null): Record<string, string>[] {
  if (receipt === null) return []
  return [receipt.values, receipt.pending?.values ?? {}, receipt.pending?.carried ?? {}]
}

// Receipts are keyed by source, destination, mapping revision and period.
export function receiptPrefix({ source, recipient, revision }: Mapping, exact = false): string {
  return (exact ? 'exact|' : '') + [source.dataset, recipient.origin, recipient.dataSet, revision, ''].join('|')
}

export async function readReceipt(store: Store, prefix: string, period: string) {
  const entry = await store.get(prefix + period)
  return { receipt: (entry?.value as Receipt | undefined) ?? null, version: entry?.version ?? null }
}

export class Delivery {
  readonly outcomes: PeriodOutcome[] = []
  // Periods this run already acted on or reported, so the scan does not repeat a recheck.
  readonly handled = new Set<string>()
  // How many times this run sent imports to DHIS2, which the period budget counts.
  sends = 0
  protected readonly ctx: Context
  protected readonly mapping: Mapping
  readonly #client: Dhis2Client
  readonly #user: string
  protected readonly receipts: Store
  protected readonly prefix: string
  readonly #expiresAt?: number

  constructor(ctx: Context, mapping: Mapping, client: Dhis2Client, user: string, expiresAt?: number) {
    this.#expiresAt = expiresAt
    this.ctx = ctx
    this.mapping = mapping
    this.#client = client
    this.#user = user
    this.receipts = ctx.store.receipts
    this.prefix = receiptPrefix(mapping, expiresAt !== undefined)
  }

  record(period: string, version: number, outcome: string, attention?: Attention) {
    const entry: PeriodOutcome = { period, version, outcome, ...(attention && { code: attention.code }),
      ...(attention?.codes?.length && { codes: attention.codes }) }
    this.outcomes.push(entry)
    this.handled.add(period)
    const line = 'publish-dhis2 period=' + period + ' version=' + version + ' outcome=' + outcome +
      (attention ? ' code=' + attention.code : '') + (attention?.codes?.length ? ' conflicts=' + attention.codes.join(',') : '')
    if (attention) this.ctx.log.warn(line)
    else this.ctx.log.info(line)
  }

  async #write(period: string, receipt: Receipt, version: string | null): Promise<string> {
    if (utf8.encode(JSON.stringify(receipt)).length > storeEntryBytes) throw new Attention('receipt-too-large')
    const ttl = this.#expiresAt === undefined ? undefined : Math.floor((this.#expiresAt - Date.now()) / 1000)
    if (ttl !== undefined && ttl < 1) throw new Attention('retention-expired')
    const written = await this.receipts.put(this.prefix + period, receipt, {
      ...(version === null ? { ifAbsent: true } : { ifVersion: version }), ...(ttl && { ttl }),
    })
    // Only one run holds the lease, so a lost condition means the store changed under it.
    if (written === null) throw new Attention('receipt-conflict')
    return written
  }

  /**
   * Brings one period of DHIS2 to the desired values. A value is the
   * publisher's to change only while DHIS2 holds it as the publisher's account
   * stored it and as a receipt records it. Anything else stops the period.
   */
  async apply(period: string, receipt: Receipt | null, entry: string | null,
    target: { version: number; contentDigest: string | null; action: Action; desired: Desired }): Promise<string> {
    const pe = dhis2Period(period)
    const before = await this.#client.values(this.mapping, pe)
    const maps = ownedValues(receipt)
    const owned = (key: string, value: string) => maps.some(map => Object.hasOwn(map, key) && map[key] === value)
    const keys = new Set([...target.desired.keys(), ...maps.flatMap(map => Object.keys(map))])
    const upserts = new Map<string, string | null>()
    const deletes = new Map<string, string | null>()
    for (const key of keys) {
      const wanted = target.desired.get(key) ?? null
      const stored = before.get(key)
      const ours = stored !== undefined && stored.value !== null && stored.storedBy === this.#user && owned(key, stored.value)
      // A value someone entered or changed, or one no receipt records, is never
      // claimed, overwritten or removed, even when it is the value wanted.
      if (stored !== undefined && !ours) throw new Attention('ownership-uncertain')
      if (wanted !== null) {
        if (stored?.value !== wanted) upserts.set(key, wanted)
      } else if (stored !== undefined) {
        deletes.set(key, null)
      }
    }
    const values = Object.fromEntries([...target.desired].filter((pair): pair is [string, string] => pair[1] !== null))
    const final: Receipt = {
      period, version: target.version, contentDigest: target.contentDigest,
      state: target.action === 'withdraw' ? 'withdrawn' : 'delivered', values,
    }
    if (upserts.size === 0 && deletes.size === 0) {
      await this.#write(period, final, entry)
      return target.action === 'withdraw' ? 'withdrawn' : receipt?.pending ? 'confirmed' : 'in-place'
    }

    for (const [changes, strategy] of [[upserts, 'CREATE_AND_UPDATE'], [deletes, 'DELETE']] as const) {
      if (changes.size === 0) continue
      const dry = await this.#client.importValues(this.mapping, changes, strategy, true)
      if (dry.kind !== 'success') throw new Attention(dry.kind === 'refused' ? 'dry-run-refused' : 'target-unavailable', refusalCodes(dry))
    }
    // Recorded before sending, so a run that stops after the send can still
    // recognise these values as the publisher's.
    const base: Receipt = receipt ?? { period, version: 0, contentDigest: null, state: 'none', values: {} }
    // A pending action this one replaces may have stored values no confirmed
    // receipt records. Those DHIS2 still holds as the publisher stored them
    // stay owned until a later read confirms them absent or replaced.
    const carried: Record<string, string> = {}
    for (const map of [receipt?.pending?.values ?? {}, receipt?.pending?.carried ?? {}]) {
      for (const [key, value] of Object.entries(map)) {
        const held = before.get(key)
        if (held?.value === value && held.storedBy === this.#user && base.values[key] !== value && values[key] !== value) carried[key] = value
      }
    }
    entry = await this.#write(period, { ...base, pending: {
      version: target.version, contentDigest: target.contentDigest, action: target.action, values,
      ...(Object.keys(carried).length && { carried }),
    } }, entry)

    // The first import that does not plainly succeed stops the sends: after an
    // unknown outcome the next import is not sent, and the read below and the
    // next run decide what DHIS2 holds.
    let stopped: ImportResult | undefined
    this.sends++
    for (const [changes, strategy] of [[upserts, 'CREATE_AND_UPDATE'], [deletes, 'DELETE']] as const) {
      if (changes.size === 0) continue
      // Dry runs and earlier imports can overlap a manual edit. DHIS2 offers
      // no conditional aggregate write, so recheck just before each send.
      const current = await this.#client.values(this.mapping, pe)
      for (const key of changes.keys()) {
        const prior = before.get(key)
        const now = current.get(key)
        if (now?.value !== prior?.value || now?.storedBy !== prior?.storedBy) throw new Attention('ownership-uncertain')
      }
      const result = await this.#client.importValues(this.mapping, changes, strategy, false)
      if (result.kind !== 'success' || (strategy === 'DELETE' && result.deleted !== changes.size)) {
        stopped = result
        break
      }
    }

    // Whatever DHIS2 answered, its stored values decide what is recorded.
    const after = await this.#client.values(this.mapping, pe)
    const matches = Object.entries(values).every(([key, value]) => {
      const stored = after.get(key)
      return stored?.value === value && stored.storedBy === this.#user
    }) && [...deletes.keys()].every(key => !after.has(key))
    if (stopped && stopped.kind !== 'unknown') throw new Attention('import-refused', refusalCodes(stopped))
    if (!matches) throw new Attention(stopped ? 'import-outcome-unknown' : 'target-mismatch')
    if (deletes.size) {
      const removed = await this.#client.values(this.mapping, pe, true)
      if (![...deletes.keys()].every(key => removed.get(key)?.deleted === true)) throw new Attention('deletion-unverified')
    }
    await this.#write(period, final, entry)
    if (target.action === 'withdraw') return 'withdrawn'
    return receipt?.state === 'delivered' ? 'corrected' : 'delivered'
  }

  /** Removes every value the receipt owns, for a confirmed withdrawal of the delivered version. */
  async withdraw(period: string, receipt: Receipt, entry: string | null, version: number): Promise<void> {
    const desired: Desired = new Map()
    for (const key of ownedValues(receipt).flatMap(map => Object.keys(map))) desired.set(key, null)
    const outcome = await this.apply(period, receipt, entry, { version, contentDigest: null, action: 'withdraw', desired })
    this.record(period, version, outcome)
  }

  /** Runs one period's work; a period that needs the owner does not stop the others. */
  async guarded(period: string, version: number, work: () => Promise<unknown>): Promise<void> {
    try {
      await work()
    } catch (error) {
      if (error instanceof Attention) this.record(period, version, 'attention', error)
      else if (error instanceof PublishRefusal) this.record(period, version, 'attention', new Attention(error.code))
      else throw error
    }
  }

  get needsOwner(): boolean {
    return this.outcomes.some(entry => entry.outcome === 'attention')
  }
}

export type Dependencies = { fetch: typeof fetch; mapping: unknown }

export async function connect(ctx: Context, mapping: Mapping, fetch: typeof globalThis.fetch, origin: string, token: string) {
  const client = new Dhis2Client(origin, token, fetch, ctx.signal)
  const [version, user, dataSet] = await Promise.all([client.version(), client.username(), client.dataSet(mapping.recipient.dataSet)])
  checkTarget(mapping, version, dataSet)
  return { client, user }
}
