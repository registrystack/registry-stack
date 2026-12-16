import { RegistryError } from '@registrystack/client/core'
import { FunctionProblem } from '@registrystack/client/functions'
import type { FunctionContext } from '../../generated/server.js'

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu
const signInKinds = ['citizen', 'resident', 'delegate', 'registrar']
const accessProfile = 'delegation-redeemer'
const refusalFloorMs = 500

function refusal(error: unknown, status: number, code: string): boolean {
  return error instanceof RegistryError && error.kind === 'refused' && !error.outcomeUnknown &&
    error.status === status && error.code === code
}

function unresolved(error: unknown): null {
  if (refusal(error, 404, 'lookup.unresolved')) return null
  throw error
}

async function refuse(started: number, signal: AbortSignal): Promise<Response> {
  const deadline = started + refusalFloorMs
  while (performance.now() < deadline) {
    await new Promise<void>((resolve, reject) => {
      signal.throwIfAborted()
      const timer = setTimeout(() => {
        signal.removeEventListener('abort', abort)
        resolve()
      }, Math.ceil(deadline - performance.now()))
      const abort = () => {
        clearTimeout(timer)
        reject(signal.reason)
      }
      signal.addEventListener('abort', abort, { once: true })
    })
  }
  signal.throwIfAborted()
  // A FunctionProblem would add a different trace to each refusal.
  return Response.json({ message: 'The code could not be used.' }, { status: 422 })
}

export async function redeemInvitation(
  request: Request,
  ctx: FunctionContext<'redeem-invitation'>,
): Promise<Response> {
  const started = performance.now()
  const { caller, signal } = ctx
  if (caller.kind !== 'person' || caller.via !== 'page' || !signInKinds.includes(caller.person.signInKind)) {
    return new Response(null, { status: 403 })
  }
  const { subject: principal } = caller.person
  if (!principal || [...principal].length > 255) return new Response(null, { status: 403 })
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } })

  const key = request.headers.get('idempotency-key')
  const body: { code?: unknown } | null = await request.json().catch(() => null)
  const code = typeof body?.code === 'string' ? body.code.replace(/[ -]/gu, '') : ''
  // Check ASCII before uppercasing so Unicode case mappings cannot produce a valid code.
  if (!key || !uuid.test(key) || !/^[A-Za-z2-7]{16}$/u.test(code)) {
    return Response.json({ message: 'Send a 16-character invitation code and a UUID Idempotency-Key.' }, { status: 400 })
  }

  let outcomeUnknown = false
  try {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(code.toUpperCase()))
    const codeDigest = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
    const { people } = ctx.asService
    signal.throwIfAborted()
    const result = await people.call('records.delegation-invitation.lookup', {
      body: { selector: 'code-digest', values: { codeDigest } }, query: { accessProfile }, signal,
    }).catch(unresolved)
    signal.throwIfAborted()
    if (result === null) return await refuse(started, signal)

    const { recordId: invitation, domainData: { party, issuedBy, mandateUntil } } = result.data.data
    if (!uuid.test(invitation) || !party || !uuid.test(party) || !issuedBy || !mandateUntil) {
      throw new Error('BReg did not return the required invitation fields.')
    }
    if (issuedBy === principal) return await refuse(started, signal)
    const account = await people.call('records.person-account.lookup', {
      body: { selector: 'by-person-and-principal', values: { person: party, principal } },
      query: { accessProfile }, signal,
    }).catch(unresolved)
    signal.throwIfAborted()
    if (account !== null) return await refuse(started, signal)

    const idempotencyKey = ctx.idempotencyKey('redeem-invitation', invitation)
    outcomeUnknown = true
    try {
      await people.invoke('redeem-delegation-invitation', {
        invitation, codeDigest, party, principal, mandateUntil,
      }, { accessProfile, idempotencyKey, signal })
    } catch (error) {
      if (error instanceof RegistryError) outcomeUnknown = error.outcomeUnknown
      if (!refusal(error, 412, 'precondition.failed') && !refusal(error, 409, 'membership.validity-overlap')) throw error
      return await refuse(started, signal)
    }
    signal.throwIfAborted()
    return Response.json({ party })
  } catch {
    throw new FunctionProblem(502, 'function.redeem-unavailable', 'The redemption outcome is unavailable.', { outcomeUnknown })
  }
}
