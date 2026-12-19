// One bounded publishing run: read BReg release headers, deliver pinned final
// versions to DHIS2, replace owned values on a correction, remove owned values
// for a withdrawal or a newly withheld cell, and record what was confirmed.
// Logs and the answer name periods, versions and fixed codes, never values.
import { RegistryError } from '@registrystack/client/core'
import { FunctionProblem } from '@registrystack/client/functions'
import type { FunctionContext } from '../../generated/server.js'
import { checkTarget, Dhis2Client, type ImportResult } from './dhis2.ts'
import {
  approvedOrigin, checkMapping, checkRelease, desiredValues, dhis2Period, PublishRefusal,
  type Desired, type Mapping, type ReleaseHeader,
} from './mapping.ts'

// Each run reads at most this many header pages and sends to DHIS2 for at most
// this many periods.
export const budget = { pageSize: 50, pages: 4, periods: 12, rechecks: 12, reserveMs: 60_000 }
// Longer than the function's 300-second timeout, so a crashed run's lease lapses.
const leaseSeconds = 360
// The service store's limit on one entry, in bytes of JSON.
const storeEntryBytes = 65_536
const utf8 = new TextEncoder()

type Context = FunctionContext<'publish-dhis2'>
type Store = Context['store']['receipts']
type Births = Context['asService']['births']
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

class Attention extends Error {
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

class Run {
  readonly outcomes: PeriodOutcome[] = []
  // Periods this run already acted on or reported, so the scan does not repeat a recheck.
  readonly handled = new Set<string>()
  // How many times this run sent imports to DHIS2, which the period budget counts.
  sends = 0
  readonly #ctx: Context
  readonly #mapping: Mapping
  readonly #client: Dhis2Client
  readonly #user: string
  readonly #receipts: Store
  readonly #births: Births
  readonly #prefix: string

  constructor(ctx: Context, mapping: Mapping, client: Dhis2Client, user: string) {
    this.#ctx = ctx
    this.#mapping = mapping
    this.#client = client
    this.#user = user
    this.#receipts = ctx.store.receipts
    this.#births = ctx.asService.births
    const { source, recipient, revision } = mapping
    // Receipts are keyed by source, destination, mapping revision and period.
    this.#prefix = [source.dataset, recipient.origin, recipient.dataSet, revision, ''].join('|')
  }

  get prefix(): string {
    return this.#prefix
  }

  record(period: string, version: number, outcome: string, attention?: Attention) {
    const entry: PeriodOutcome = { period, version, outcome, ...(attention && { code: attention.code }),
      ...(attention?.codes?.length && { codes: attention.codes }) }
    this.outcomes.push(entry)
    this.handled.add(period)
    const line = 'publish-dhis2 period=' + period + ' version=' + version + ' outcome=' + outcome +
      (attention ? ' code=' + attention.code : '') + (attention?.codes?.length ? ' conflicts=' + attention.codes.join(',') : '')
    if (attention) this.#ctx.log.warn(line)
    else this.#ctx.log.info(line)
  }

  async receipt(period: string): Promise<{ receipt: Receipt | null; version: string | null }> {
    const entry = await this.#receipts.get(this.#prefix + period)
    return { receipt: (entry?.value as Receipt | undefined) ?? null, version: entry?.version ?? null }
  }

  async #write(period: string, receipt: Receipt, version: string | null): Promise<string> {
    if (utf8.encode(JSON.stringify(receipt)).length > storeEntryBytes) throw new Attention('receipt-too-large')
    const written = await this.#receipts.put(this.#prefix + period, receipt, version === null ? { ifAbsent: true } : { ifVersion: version })
    // Only one run holds the lease, so a lost condition means the store changed under it.
    if (written === null) throw new Attention('receipt-conflict')
    return written
  }

  /** Reads one pinned released version, or the BReg refusal that answered it. */
  async read(period: string, version: number): Promise<{ data: unknown } | { refused: RegistryError }> {
    try {
      const { data } = await this.#births.call('statistics.births.read-release-version', {
        path: { period, version }, signal: this.#ctx.signal,
      })
      return { data }
    } catch (error) {
      if (error instanceof RegistryError && error.kind === 'refused' && !error.outcomeUnknown) return { refused: error }
      throw error
    }
  }

  /**
   * The newest final version of a period that BReg has not withdrawn, from one
   * read of `/releases/{period}?status=final`. Headers are listed newest first
   * across pages, so the newest final on one page need not be the period's.
   */
  async latestFinal(period: string): Promise<number> {
    try {
      const { data } = await this.#births.call('statistics.births.read-latest-release', {
        path: { period }, query: { status: 'final' }, signal: this.#ctx.signal,
      })
      const release = (data as { release?: { period?: unknown; version?: unknown; status?: unknown } }).release
      if (release?.period !== period || release.status !== 'final' || !Number.isSafeInteger(release.version)) {
        throw new Attention('release-state-uncertain')
      }
      return release.version as number
    } catch (error) {
      // A 404 says no final is left to deliver; it never deletes anything either.
      if (error instanceof RegistryError && error.kind === 'refused' && !error.outcomeUnknown) throw new Attention('release-state-uncertain')
      throw error
    }
  }

  /**
   * Brings one period of DHIS2 to the desired values. A value is the
   * publisher's to change only while DHIS2 holds it as the publisher's account
   * stored it and as a receipt records it. Anything else stops the period.
   */
  async apply(period: string, receipt: Receipt | null, entry: string | null,
    target: { version: number; contentDigest: string | null; action: Action; desired: Desired }): Promise<string> {
    const pe = dhis2Period(period)
    const before = await this.#client.values(this.#mapping, pe)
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
      const dry = await this.#client.importValues(this.#mapping, changes, strategy, true)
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
      const current = await this.#client.values(this.#mapping, pe)
      for (const key of changes.keys()) {
        const prior = before.get(key)
        const now = current.get(key)
        if (now?.value !== prior?.value || now?.storedBy !== prior?.storedBy) throw new Attention('ownership-uncertain')
      }
      const result = await this.#client.importValues(this.#mapping, changes, strategy, false)
      if (result.kind !== 'success' || (strategy === 'DELETE' && result.deleted !== changes.size)) {
        stopped = result
        break
      }
    }

    // Whatever DHIS2 answered, its stored values decide what is recorded.
    const after = await this.#client.values(this.#mapping, pe)
    const matches = Object.entries(values).every(([key, value]) => {
      const stored = after.get(key)
      return stored?.value === value && stored.storedBy === this.#user
    }) && [...deletes.keys()].every(key => !after.has(key))
    if (stopped && stopped.kind !== 'unknown') throw new Attention('import-refused', refusalCodes(stopped))
    if (!matches) throw new Attention(stopped ? 'import-outcome-unknown' : 'target-mismatch')
    if (deletes.size) {
      const removed = await this.#client.values(this.#mapping, pe, true)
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

  /** Delivers one final release version after checking it is the release its header names. */
  async deliver(header: ReleaseHeader, receipt: Receipt | null, entry: string | null): Promise<void> {
    const read = await this.read(header.period, header.version)
    if ('refused' in read) {
      if (read.refused.status === 410 && read.refused.code === 'statistical-dataset.version-withdrawn') {
        this.record(header.period, header.version, 'skipped-withdrawn')
        return
      }
      throw new Attention('release-state-uncertain')
    }
    const document = await checkRelease(this.#mapping, header, read.data)
    const desired = desiredValues(this.#mapping, document)
    const outcome = await this.apply(header.period, receipt, entry,
      { version: header.version, contentDigest: header.contentDigest ?? null, action: 'deliver', desired })
    this.record(header.period, header.version, outcome)
  }

  /** Acts on one period as its newest headers on a page describe it. */
  async period(period: string, headers: ReleaseHeader[]): Promise<void> {
    const { receipt, version: entry } = await this.receipt(period)
    const finals = headers.filter(header => header.status === 'final' && header.withdrawal === undefined)
    const newest = finals.reduce<ReleaseHeader | undefined>((best, header) => !best || header.version > best.version ? header : best, undefined)
    const acted = receipt?.pending?.version ?? (receipt?.state === 'none' ? 0 : receipt?.version ?? 0)
    if (newest && (newest.version > (receipt?.version ?? 0) || receipt?.pending?.version === newest.version)) {
      // A newer final listed on an earlier page supersedes this one; the scan
      // delivers it when it reaches that page again.
      if (await this.latestFinal(period) > newest.version) {
        this.record(period, newest.version, 'superseded')
        return
      }
      await this.deliver(newest, receipt, entry)
      return
    }
    const withdrawn = headers.find(header => header.withdrawal !== undefined && header.version === acted)
    if (receipt && withdrawn && receipt.state !== 'withdrawn') {
      await this.withdraw(period, receipt, entry, withdrawn.version)
      return
    }
    // A final older than the delivered or withdrawn version is never restored.
    if (newest && receipt && newest.version < receipt.version) this.record(period, newest.version, 'older-than-delivered')
  }

  /**
   * Rechecks delivered periods by their pinned version: completes a pending
   * delivery, and removes owned values only for a confirmed withdrawal. Any
   * other refusal, a 404 included, stops that period without deleting.
   */
  async recheck(runs: Store): Promise<void> {
    const pointer = await runs.get('recheck')
    const after = (pointer?.value as { after?: string } | undefined)?.after
    const listed = await this.#receipts.list({ prefix: this.#prefix, limit: budget.rechecks, ...(after ? { after } : {}) })
    for (const { value, version: entry } of listed.entries) {
      const receipt = value as Receipt
      const pinned = receipt.pending?.version ?? receipt.version
      if (receipt.state === 'withdrawn' && !receipt.pending) continue
      if (receipt.state === 'none' && !receipt.pending) continue
      await this.guarded(receipt.period, pinned, async () => {
        const read = await this.read(receipt.period, pinned)
        if (!('refused' in read)) {
          if (!receipt.pending) return
          // The notification may arrive while an older send is pending.
          // Let the header scan deliver a newer final in this same run.
          if (await this.latestFinal(receipt.period) > pinned) return
          const desired: Desired = new Map(Object.entries(receipt.pending.values))
          for (const owned of Object.keys(receipt.values)) if (!desired.has(owned)) desired.set(owned, null)
          const { action, contentDigest } = receipt.pending
          this.record(receipt.period, pinned, await this.apply(receipt.period, receipt, entry, { version: pinned, contentDigest, action, desired }))
          return
        }
        if (read.refused.status === 410 && read.refused.code === 'statistical-dataset.version-withdrawn') {
          await this.withdraw(receipt.period, receipt, entry, pinned)
          return
        }
        throw new Attention('release-state-uncertain')
      })
    }
    await runs.put('recheck', { after: listed.next ?? null })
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

type Dependencies = { fetch: typeof fetch; mapping: unknown }

function answer(status: number, body: Record<string, unknown>): Response {
  return Response.json(body, { status })
}

/**
 * The publishing function. 200 reports a finished or resumable run, 409 an
 * overlapping run, and 422 a run in which some period needs the owner.
 */
export async function publish(request: Request, ctx: Context, dependencies: Dependencies): Promise<Response> {
  const webhook = ctx.caller.kind === 'service' && ctx.caller.via === 'webhook' && ctx.webhook?.delivery === 'inline'
  if (!webhook && (ctx.caller.kind !== 'service' || ctx.caller.via !== 'machine' || ctx.caller.role !== 'dhis2-publisher')) {
    return new Response(null, { status: 403 })
  }
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } })
  // Session authenticates the bytes. No event field selects a period, a
  // version, an authority or a deletion. Only a finished scan is acknowledged.
  const result = await reconcile(ctx, dependencies, webhook)
  if (!webhook) return result
  if (result.ok && (await result.json()).status === 'complete') return new Response(null, { status: 204 })
  return new Response(null, { status: 503, headers: { 'Retry-After': '60' } })
}

async function reconcile(ctx: Context, dependencies: Dependencies, webhook: boolean): Promise<Response> {
  let mapping: Mapping
  let origin: string
  try {
    mapping = checkMapping(dependencies.mapping)
    origin = approvedOrigin(ctx.secrets['dhis2-base-url'])
    if (origin !== mapping.recipient.origin) throw new PublishRefusal('destination-not-approved', 'The DHIS2 address is not the mapped recipient.')
  } catch (error) {
    if (!(error instanceof PublishRefusal)) throw error
    ctx.log.warn('publish-dhis2 stopped code=' + error.code)
    return answer(422, { status: 'attention', code: error.code, periods: [] })
  }

  const runs = ctx.store.runs
  const lease = await runs.put('lease', { callId: ctx.callId }, { ifAbsent: true, ttl: leaseSeconds })
  if (lease === null) return answer(409, { status: 'busy', periods: [] })
  try {
    let run: Run
    try {
      // A missing token is the owner's to fix, like any other refused setting.
      const client = new Dhis2Client(origin, ctx.secrets['dhis2-token'] ?? '', dependencies.fetch, ctx.signal)
      const [version, user, dataSet] = await Promise.all([client.version(), client.username(), client.dataSet(mapping.recipient.dataSet)])
      checkTarget(mapping, version, dataSet)
      run = new Run(ctx, mapping, client, user)
    } catch (error) {
      if (!(error instanceof PublishRefusal)) throw error
      ctx.log.warn('publish-dhis2 stopped code=' + error.code)
      return answer(422, { status: 'attention', code: error.code, periods: [] })
    }

    await run.recheck(runs)

    // A prompt starts at the newest page and never displaces the cron cursor.
    const progress = webhook ? null : await runs.get('progress')
    let cursor = (progress?.value as { cursor?: string | null } | undefined)?.cursor ?? null
    let acted = 0
    let more = true
    for (let page = 0; page < budget.pages && more; page++) {
      let headers: { items: ReleaseHeader[]; nextCursor: string | null }
      try {
        headers = await ctx.asService.births.statistics_births_list_releasesPage(
          { query: { limit: budget.pageSize }, signal: ctx.signal }, cursor ?? undefined)
      } catch (error) {
        if (!(error instanceof RegistryError)) throw error
        // BReg refuses a saved cursor once it expires or the package changes.
        // The scan starts again from the newest page, once, and receipts keep
        // that from delivering a period twice.
        if (page === 0 && cursor !== null && error.code === 'query.cursor-invalid') {
          cursor = null
          await runs.delete('progress')
          page--
          continue
        }
        ctx.log.warn('publish-dhis2 stopped code=release-list-unavailable')
        return answer(422, { status: 'attention', code: 'release-list-unavailable', periods: run.outcomes })
      }
      const byPeriod = new Map<string, ReleaseHeader[]>()
      for (const header of headers.items) {
        if (header.dataset !== mapping.source.dataset) continue
        byPeriod.set(header.period, [...(byPeriod.get(header.period) ?? []), header])
      }
      let finished = true
      for (const [period, list] of byPeriod) {
        if (run.handled.has(period)) continue
        if (acted >= budget.periods || ctx.timeLeft() < budget.reserveMs) {
          finished = false
          break
        }
        const newest = list.reduce((best, header) => header.version > best ? header.version : best, 0)
        // Only a period that sent imports counts, so periods that report the
        // same attention or state every run cannot hold the scan on one page.
        const before = run.sends
        await run.guarded(period, newest, () => run.period(period, list))
        if (run.sends > before) acted++
      }
      // A page is passed only when every period on it was looked at; otherwise
      // the next run starts on it again, and receipts make that harmless.
      if (!finished) break
      cursor = headers.nextCursor
      if (cursor === null) more = false
      if (!webhook) await runs.put('progress', { cursor })
    }
    const status = run.needsOwner ? 'attention' : more ? 'more' : 'complete'
    return answer(run.needsOwner ? 422 : 200, { status, periods: run.outcomes })
  } catch (error) {
    // The error's own text can carry upstream data; only its kind is logged.
    const kind = error instanceof Error && /^[A-Za-z]{1,64}$/u.test(error.name) ? error.name : 'unknown'
    ctx.log.error('publish-dhis2 stopped code=run-failed error=' + kind)
    throw new FunctionProblem(502, 'function.publish-unavailable', 'The publishing run stopped before it finished.', { outcomeUnknown: true })
  } finally {
    await runs.delete('lease', { ifVersion: lease })
  }
}
