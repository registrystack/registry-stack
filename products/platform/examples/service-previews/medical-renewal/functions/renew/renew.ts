import type { Schema_action_renew_target_conditions_response } from '../../generated/service.licences.js'

type RenewalCommand = {
  input: { licenceId: string; newExpiresOn: string }
  preconditions: Schema_action_renew_target_conditions_response['preconditions']
  idempotencyKey: string
}

type Submission = {
  licenceId?: unknown
  reviewedExpiresOn?: unknown
  preconditions?: { licenceId?: { ifMatch?: unknown } }
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const dateOnly = /^\d{4}-\d{2}-\d{2}$/

function nextExpiry(value: unknown) {
  if (typeof value !== 'string' || !dateOnly.test(value)) return undefined
  const date = new Date(value + 'T00:00:00Z')
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value
    || date.getUTCFullYear() === 9999) return undefined
  const month = date.getUTCMonth()
  date.setUTCFullYear(date.getUTCFullYear() + 1)
  if (date.getUTCMonth() !== month) date.setUTCDate(0)
  return date.toISOString().slice(0, 10)
}

function answer(body: object, status: number) {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } })
}

export async function handleRenewal(
  request: Request,
  renew: (command: RenewalCommand) => Promise<{ recordId: string } | { status: number }>,
) {
  if (request.method !== 'POST') return answer({ message: 'Send a POST request.' }, 405)
  const idempotencyKey = request.headers.get('idempotency-key')
  if (!idempotencyKey || !uuid.test(idempotencyKey)) {
    return answer({ message: 'Send the renewal attempt key.' }, 400)
  }

  let submission: Submission | null
  try {
    submission = await request.json()
  } catch {
    return answer({ message: 'Send the reviewed renewal as JSON.' }, 400)
  }
  const licenceId = submission?.licenceId
  const newExpiresOn = nextExpiry(submission?.reviewedExpiresOn)
  const ifMatch = submission?.preconditions?.licenceId?.ifMatch
  if (typeof licenceId !== 'string' || !uuid.test(licenceId) || !newExpiresOn
    || typeof ifMatch !== 'string' || !ifMatch) {
    return answer({ message: 'Send the licence and condition from the review page.' }, 400)
  }

  try {
    // Reuse the reviewed condition and date so a retry uses the original Action input.
    const result = await renew({ input: { licenceId, newExpiresOn },
      preconditions: { licenceId: { ifMatch } }, idempotencyKey })
    if ('status' in result) return answer({ message: 'BReg refused the renewal.' }, result.status)
    return answer(result, 200)
  } catch {
    return answer({ message: 'The renewal outcome is unavailable. Retry the same attempt.' }, 502)
  }
}
