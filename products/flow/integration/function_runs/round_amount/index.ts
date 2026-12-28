// SPDX-License-Identifier: Apache-2.0
import { defineFunction } from '../../generated/server.js'

export default defineFunction('round_amount', async (request, ctx) => {
  if (ctx.caller.kind !== 'service' || ctx.caller.via !== 'machine' || request.method !== 'POST') {
    return new Response(null, { status: 403 })
  }
  // The host checks the full deployment digest at startup. The generated
  // binding exposes its short label as an additional per-call drift check.
  const tag = '"' + ctx.version + '"'
  if (!ctx.version || request.headers.get('if-match') !== tag) {
    return new Response(null, { status: 412 })
  }
  const key = request.headers.get('idempotency-key')
  const body = await request.json().catch(() => null)
  if (!key || !body || Object.keys(body).length !== 1 || !Number.isSafeInteger(body.amount)
      || body.amount < 0 || body.amount > 1_000_000) {
    return new Response(null, { status: 400 })
  }
  return Response.json({ status: 'computed', rounded: body.amount - body.amount % 100 }, {
    headers: { etag: tag, 'idempotency-key': key },
  })
})
