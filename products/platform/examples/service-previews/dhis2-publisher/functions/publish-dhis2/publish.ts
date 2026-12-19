// One bounded publishing run: read BReg release headers, deliver pinned final
// versions to DHIS2, replace owned values on a correction, remove owned values
// for a withdrawal or a newly withheld cell, and record what was confirmed.
// Logs and the answer name periods, versions and fixed codes, never values.
import { RegistryError } from '@registrystack/client/core'
import { FunctionProblem } from '@registrystack/client/functions'
import { Attention, connect, Delivery, leaseSeconds, readReceipt, type Context, type Dependencies, type Receipt, type Store } from './delivery.ts'
import { approvedOrigin, checkMapping, checkRelease, desiredValues, PublishRefusal,
  type Desired, type Mapping, type ReleaseHeader } from './mapping.ts'

// Each run reads at most this many header pages and sends to DHIS2 for at most
// this many periods.
export const budget = { pageSize: 50, pages: 4, periods: 12, rechecks: 12, reserveMs: 60_000 }

class Run extends Delivery {
  /** Reads one pinned released version, or the BReg refusal that answered it. */
  async read(period: string, version: number): Promise<{ data: unknown } | { refused: RegistryError }> {
    try {
      const { data } = await this.ctx.asService.births.call('statistics.births.read-release-version', {
        path: { period, version }, query: { definitionDigest: this.mapping.source.definitionDigest }, signal: this.ctx.signal,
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
      const { data } = await this.ctx.asService.births.call('statistics.births.read-latest-release', {
        path: { period }, query: { status: 'final', definitionDigest: this.mapping.source.definitionDigest }, signal: this.ctx.signal,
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
    const document = await checkRelease(this.mapping, header, read.data)
    const desired = desiredValues(this.mapping, document)
    const outcome = await this.apply(header.period, receipt, entry,
      { version: header.version, contentDigest: header.contentDigest ?? null, action: 'deliver', desired })
    this.record(header.period, header.version, outcome)
  }

  /** Acts on one period as its newest headers on a page describe it. */
  async period(period: string, headers: ReleaseHeader[]): Promise<void> {
    const { receipt, version: entry } = await readReceipt(this.receipts, this.prefix, period)
    const finals = headers.filter(header => header.status === 'final' && header.withdrawal === undefined)
    const newest = finals.reduce<ReleaseHeader | undefined>((best, header) => !best || header.version > best.version ? header : best, undefined)
    const acted = receipt?.pending?.version ?? (receipt?.state === 'none' ? 0 : receipt?.version ?? 0)
    if (newest && (newest.version > acted || receipt?.pending?.version === newest.version)) {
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
    if (receipt && withdrawn && (receipt.state !== 'withdrawn' || receipt.pending)) {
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
    const listed = await this.receipts.list({ prefix: this.prefix, limit: budget.rechecks, ...(after ? { after } : {}) })
    for (const { value, version: entry } of listed.entries) {
      const receipt = value as Receipt
      const pinned = receipt.pending?.version ?? receipt.version
      if (receipt.state === 'withdrawn' && !receipt.pending) continue
      if (receipt.state === 'none' && !receipt.pending) continue
      await this.guarded(receipt.period, pinned, async () => {
        const read = await this.read(receipt.period, pinned)
        if (!('refused' in read)) {
          if (!receipt.pending) return
          // Finish even when the cron cursor has passed the newer final.
          const desired: Desired = new Map(Object.entries(receipt.pending.values))
          for (const owned of Object.keys(receipt.values)) if (!desired.has(owned)) desired.set(owned, null)
          const { action, contentDigest } = receipt.pending
          this.record(receipt.period, pinned, await this.apply(receipt.period, receipt, entry, { version: pinned, contentDigest, action, desired }))
          // A notification can still deliver a newer final in this same run.
          this.handled.delete(receipt.period)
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

}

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
    if (mapping.source.definitionDigest === 'sha256:' + '0'.repeat(64)) {
      throw new PublishRefusal('definition-drift', 'Pin the reviewed release definition.')
    }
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
      const { client, user } = await connect(ctx, mapping, dependencies.fetch, origin, ctx.secrets['dhis2-token'] ?? '')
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
          { query: { limit: budget.pageSize, definitionDigest: mapping.source.definitionDigest }, signal: ctx.signal }, cursor ?? undefined)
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
    // Check after pinned work so old withdrawals still reach the recipient.
    // BReg lists up to 100 definitions with stored releases. An inactive pin
    // proves drift even before the replacement has releases. If neither
    // definition is listed, the release reader cannot establish a change.
    try {
      const { data } = await ctx.asService.births.call('statistics.births.list-release-definitions', { signal: ctx.signal })
      const pinned = mapping.source.definitionDigest
      if (data.definitions.some(item => item.active ? item.definitionDigest !== pinned : item.definitionDigest === pinned)) {
        ctx.log.warn('publish-dhis2 code=definition-drift')
        return answer(422, { status: 'attention', code: 'definition-drift', periods: run.outcomes })
      }
    } catch (error) {
      if (!(error instanceof RegistryError)) throw error
      ctx.log.warn('publish-dhis2 stopped code=release-list-unavailable')
      return answer(422, { status: 'attention', code: 'release-list-unavailable', periods: run.outcomes })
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
