import { defineFunction } from '../../generated/server.js'

// One signed call that reaches two products. The function reads one business Record as the
// registrar who called, then opens a Casework Review request for it as the service's intake
// role, whose only grant is Casework's requester profile. Session's pass door puts this call's
// trace context on both product calls, so Session's journal, BReg's audit file and Casework's
// audit file each record the call's registry-call-id.
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function answer(body: object, status: number) {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } })
}

async function sha256(value: unknown) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(value)))
  return 'sha256:' + Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
}

export default defineFunction('open-business-review', async (request, ctx) => {
  // A registrar asks for the review, so a caller that is not a person is refused.
  if (ctx.caller.kind !== 'person') return new Response(null, { status: 403 })
  if (request.method !== 'POST') return answer({ message: 'Send a POST request.' }, 405)
  let submitted: { recordId?: unknown } | null
  try {
    submitted = await request.json()
  } catch {
    return answer({ message: 'Send the business Record ID as JSON.' }, 400)
  }
  const recordId = submitted?.recordId
  if (typeof recordId !== 'string' || !uuid.test(recordId)) return answer({ message: 'Send a business Record ID.' }, 400)

  const record = await ctx.asCaller.businesses.read('business', recordId, { accessProfile: 'business-registrar' })
  const { legalName, registrationNumber } = record.data
  if (typeof legalName !== 'string' || typeof registrationNumber !== 'string') {
    throw new Error('BReg returned a business Record without its name and registration number.')
  }
  const created = await ctx.asService.casework.call('createOrRecoverReviewRequest', {
    query: { accessProfile: 'requester' },
    body: {
      policy: { id: 'decision' },
      subject: { source: 'businesses', type: 'business', id: record.id, version: record.revision, digest: await sha256(record.data) },
      requesterReference: record.id,
      context: {
        mode: 'submitted',
        snapshot: {
          summary: ('Review the registration of ' + legalName).slice(0, 160),
          reference: registrationNumber,
        },
      },
    },
  })
  return answer({ recordId: record.id, requestId: created.data.requestId }, 200)
})
