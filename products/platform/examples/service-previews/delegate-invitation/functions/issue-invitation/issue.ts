import { RegistryError } from '@registrystack/client/core'
import { FunctionProblem } from '@registrystack/client/functions'
import type { FunctionContext } from '../../generated/server.js'

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu
const signInKinds = ['preview', 'resident', 'delegate', 'registrar', 'citizen']
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

type InvitationRequest = {
  accessProfile?: unknown
  party?: unknown
  mandateUntil?: unknown
  validDays?: unknown
}

async function invitationCode() {
  // Five independent bits per character give 80 bits without a secret to manage.
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  const code = Array.from(bytes, byte => alphabet[byte & 31]).join('')
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(code))
  const codeDigest = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
  return { code, codeDigest }
}

export async function issueInvitation(
  request: Request,
  ctx: FunctionContext<'issue-invitation'>,
): Promise<Response> {
  const { caller, signal } = ctx
  if (caller.kind !== 'person' || caller.via !== 'page' || !signInKinds.includes(caller.person.signInKind)) {
    return new Response(null, { status: 403 })
  }
  const { subject: issuedBy } = caller.person
  if (!issuedBy || [...issuedBy].length > 255) return new Response(null, { status: 403 })
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } })

  const key = request.headers.get('idempotency-key')
  const body: InvitationRequest | null = await request.json().catch(() => null)
  const { accessProfile, party, mandateUntil, validDays = 7 } = body ?? {}
  if (!key || !uuid.test(key) || (accessProfile !== 'resident' && accessProfile !== 'registrar') ||
      typeof party !== 'string' || !uuid.test(party) || typeof mandateUntil !== 'string' || !mandateUntil.trim() ||
      typeof validDays !== 'number' || !Number.isInteger(validDays) || validDays < 1 || validDays > 30) {
    return Response.json({
      message: 'Send a resident or registrar accessProfile, party UUID, mandateUntil timestamp and UUID Idempotency-Key. ' +
        'If supplied, validDays must be a whole number from 1 to 30.',
    }, { status: 400 })
  }

  let outcomeUnknown = false
  try {
    const { code, codeDigest } = await invitationCode()
    const idempotencyKey = ctx.idempotencyKey('issue-invitation')
    signal.throwIfAborted()
    outcomeUnknown = true
    await ctx.asCaller.people.invoke('issue-delegation-invitation', {
      party, codeDigest, issuedBy, validDays, mandateUntil,
    }, { accessProfile, idempotencyKey, signal })
    signal.throwIfAborted()
    return Response.json({ code: code.match(/.{4}/gu)!.join('-') }, { headers: { 'Cache-Control': 'no-store' } })
  } catch (error) {
    if (error instanceof RegistryError) {
      outcomeUnknown = error.outcomeUnknown
      if (error.kind === 'refused' && !outcomeUnknown && error.status &&
          error.status >= 400 && error.status < 500 && error.status !== 401 && error.status !== 429) {
        throw new FunctionProblem(error.status, 'function.product-refused', 'BReg refused the invitation.', {
          outcomeUnknown,
        })
      }
    }
    throw new FunctionProblem(502, 'function.issue-unavailable',
      'The invitation outcome is unavailable. Check the register before trying again.', { outcomeUnknown })
  }
}
