// A separately installed machine role. A request never supplies an approval,
// recipient, period or batch. Exact reads are mutable even within one day.
import type { FunctionContext } from '../../generated/server.js'
import { approvedOrigin, checkMapping, contentDigest, desiredValues, object, PublishRefusal, statisticsFormat,
  type Mapping, type StatisticsDocument } from './mapping.ts'
import { connect, Delivery, leaseSeconds, readReceipt, receiptPrefix, type Dependencies } from './delivery.ts'

type Context = FunctionContext<'publish-dhis2'>
type Approval = {
  scope: string; period: string; batch: number; evaluatedAt: string; action: 'deliver' | 'revoke'
  agreement: string; approvedBy: string; smallCells: string; retainUntil: string; correction: string; revocation: string
}
type Batch = { state: 'revoked'; batch: number } | {
  state: 'active' | 'revoking'; batch: number; binding: string; evaluatedAt: string; digest: string
}

function day(value: string) {
  const ms = Date.parse(value)
  return typeof value === 'string' && Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === value
}

function checkApproval(raw: unknown): Approval {
  const a = object(raw, ['scope', 'period', 'batch', 'evaluatedAt', 'action', 'agreement', 'approvedBy',
    'smallCells', 'retainUntil', 'correction', 'revocation'], 'approval') as Approval
  const identifier = (value: string) => typeof value === 'string' && /^[a-z][a-z0-9_-]{0,63}$/u.test(value)
  const today = new Date().toISOString().slice(0, 10)
  if (a.scope !== 'statistics-officer' || (a.action === 'deliver' && a.evaluatedAt !== today)
    || !identifier(a.agreement) || !identifier(a.approvedBy) || a.smallCells !== 'owner-approved'
    || a.correction !== 'next-batch-only' || a.revocation !== 'delete-owned-unchanged'
    || !['deliver', 'revoke'].includes(a.action) || !Number.isSafeInteger(a.batch) || a.batch < 1
    || typeof a.period !== 'string' || !/^\d{4}-(0[1-9]|1[0-2])$/u.test(a.period)
    || !day(a.evaluatedAt) || a.period >= a.evaluatedAt.slice(0, 7) || a.evaluatedAt > today
    || !day(a.retainUntil) || Date.parse(a.retainUntil) - Date.now() <= 300_000
    || Date.parse(a.retainUntil) - Date.parse(a.evaluatedAt) > 365 * 86400000) {
    throw new PublishRefusal('exact-approval', 'Review the restricted batch and its approval.')
  }
  return a
}

function checkedValues(mapping: Mapping, approval: Approval, data: unknown) {
  const doc = data as StatisticsDocument & {
    exact?: { evaluatedAt: string; accessProfile: string }
    periods: { code: string; ended: boolean; version?: unknown }[]
  }
  if (doc?.format !== statisticsFormat || doc.dataset?.id !== mapping.source.dataset
    || doc.dataset.definitionDigest !== mapping.source.definitionDigest || doc.dataset.granularity !== 'month'
    || doc.dataset.unitType !== 'birth' || doc.exact?.accessProfile !== 'births-exact-reader'
    || doc.exact.evaluatedAt !== approval.evaluatedAt || doc.periods?.length !== 1
    || doc.periods[0].code !== approval.period || doc.periods[0].ended !== true || 'version' in doc.periods[0]
    || ['release', 'disclosure', 'selection', 'live'].some(key => key in doc)
    || doc.tables.some(table => table.cells.some(cell => cell.status !== 'exact'))) {
    throw new PublishRefusal('exact-mismatch', 'The response is not the approved exact read.')
  }
  return desiredValues(mapping, doc)
}

const refuse = (code: string) => Response.json({ status: 'attention', code }, { status: 422 })
const complete = () => Response.json({ status: 'complete' })

export async function publishExact(request: Request, ctx: Context, dependencies: Dependencies & { approval: unknown }): Promise<Response> {
  if (ctx.caller.kind !== 'service' || ctx.caller.via !== 'machine' || ctx.caller.role !== 'dhis2-exact' || ctx.webhook) {
    return new Response(null, { status: 403 })
  }
  if (request.method !== 'POST') return new Response(null, { status: 405 })
  const runs = ctx.store.runs
  const lease = await runs.put('lease', { callId: ctx.callId }, { ifAbsent: true, ttl: leaseSeconds })
  if (!lease) return new Response(null, { status: 409 })
  try {
    const approval = checkApproval(dependencies.approval)
    const mapping = checkMapping(dependencies.mapping, 'exact')
    if (mapping.source.dataset !== 'births' || mapping.source.definitionDigest === 'sha256:' + '0'.repeat(64)) {
      return refuse('exact-approval')
    }
    const origin = approvedOrigin(ctx.secrets['exact-base-url'])
    if (origin !== mapping.recipient.origin) return refuse('destination-not-approved')
    const { period, batch, evaluatedAt, action, ...policy } = approval
    const expiresAt = Date.parse(approval.retainUntil)
    // The pinned server version is checked on connection. A patch upgrade
    // does not change the recipient or the owner's authority to remove data.
    const { version: _version, ...recipient } = mapping.recipient
    const binding = await contentDigest({ mapping: { ...mapping, recipient }, policy, period })
    const key = 'exact|' + period
    const saved = await runs.get(key)
    const prior = saved?.value as Batch | undefined
    const revoke = action === 'revoke'
    if (prior?.state === 'revoked') return revoke && batch === prior.batch ? complete() : refuse('exact-revoked')
    if (!prior && (batch !== 1 || revoke)) return refuse('exact-batch')
    if (prior && (prior.binding !== binding || batch < prior.batch || batch > prior.batch + 1
      || (batch === prior.batch && evaluatedAt !== prior.evaluatedAt) || evaluatedAt < prior.evaluatedAt
      || (prior.state === 'revoking' && !revoke) || (revoke && batch !== prior.batch))) {
      return refuse('exact-batch')
    }
    const save = async (value: Batch) => {
      const options = value.state === 'revoked' ? {} : { ttl: Math.floor((expiresAt - Date.now()) / 1000) }
      const written = await runs.put(key, value, options)
      if (!written) throw new PublishRefusal('receipt-conflict', 'Could not save the batch.')
    }
    const { receipt, version } = await readReceipt(ctx.store.receipts, receiptPrefix(mapping, true), period)
    // Every send is preceded by a receipt. A refused dry run can leave
    // only the batch binding, with nothing at the destination to remove.
    if (revoke && !receipt) {
      await save({ batch, state: 'revoked' })
      return complete()
    }
    // Stop all deliveries as soon as the owner orders removal, even when
    // the destination is unavailable. A retry can only finish the removal.
    if (revoke && prior) await save({ ...prior, state: 'revoking' })
    const { client, user } = await connect(ctx, mapping, dependencies.fetch, origin, ctx.secrets['exact-token'] ?? '')
    const run = new Delivery(ctx, mapping, client, user, expiresAt)
    if (revoke && receipt) {
      await run.guarded(period, batch, () => run.withdraw(period, receipt, version, batch))
      if (run.needsOwner) return refuse(run.outcomes[0].code ?? 'ownership-uncertain')
      await save({ batch, state: 'revoked' })
      return complete()
    }
    const { data } = await ctx.asService.births.call('statistics.births.read-exact', {
      query: { from: period, to: period }, signal: ctx.signal,
    })
    const desired = checkedValues(mapping, approval, data)
    const digest = await contentDigest(data)
    if (prior?.batch === batch && prior.digest !== digest) return refuse('exact-batch-changed')
    // Bind before the dry run too. A refused or interrupted import cannot
    // silently substitute a different computation on retry.
    await save({ state: 'active', batch, binding, evaluatedAt, digest })
    await run.guarded(period, batch, () => run.apply(period, receipt, version,
      { version: batch, contentDigest: digest, action: 'deliver', desired }))
    return run.needsOwner ? refuse(run.outcomes[0].code ?? 'import-refused') : complete()
  } catch (error) {
    if (error instanceof PublishRefusal) return refuse(error.code)
    ctx.log.error('publish-dhis2 stopped code=exact-unavailable')
    return Response.json({ status: 'attention', code: 'exact-unavailable' }, { status: 502 })
  } finally {
    if (!await runs.delete('lease', { ifVersion: lease })) ctx.log.error('publish-dhis2 stopped code=lease-conflict')
  }
}
