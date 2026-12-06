import { RegistryError } from '@registrystack/client/core'
import { FunctionProblem } from '@registrystack/client/functions'
import type { FunctionContext } from '../../generated/server.js'

const attemptKey = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu
const proofCode = /^[A-Z2-7]{10}$/u
const accessProfile = 'business-claim-service'
const refusalFloorMs = 500
const systemClock = {
  now: () => performance.now(),
  sleep: (ms: number, signal: AbortSignal) => new Promise<void>((resolve, reject) => {
    signal.throwIfAborted()
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', abort)
      resolve()
    }, ms)
    const abort = () => {
      clearTimeout(timer)
      reject(signal.reason)
    }
    signal.addEventListener('abort', abort, { once: true })
  }),
}

function refusal(error: unknown, status: number, code: string): boolean {
  return error instanceof RegistryError && error.kind === 'refused' && !error.outcomeUnknown &&
    error.status === status && error.code === code
}

export async function claimBusiness(
  request: Request,
  ctx: FunctionContext<'claim-business'>,
  clock = systemClock,
): Promise<Response> {
  const started = clock.now()
  const { caller, signal } = ctx
  const issuer = ctx.secrets['claimant-issuer']
  if (caller.kind !== 'person' || caller.via !== 'page' ||
      caller.person.signInKind !== 'business-claimant' || !issuer || caller.person.issuer !== issuer) {
    return new Response(null, { status: 403 })
  }
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } })

  const key = request.headers.get('idempotency-key')
  const body: { registrationNumber?: unknown; proof?: unknown } | null = await request.json().catch(() => null)
  const { registrationNumber, proof } = body ?? {}
  const { subject: principal } = caller.person
  if (!key || !attemptKey.test(key) ||
      typeof registrationNumber !== 'string' || registrationNumber.length === 0 ||
      registrationNumber.length > 64 || [...registrationNumber].length > 32 ||
      typeof proof !== 'string' || proof.length !== 10 || !proofCode.test(proof)) {
    return Response.json({ message: 'Send a registration number, a claim code and an attempt key.' }, { status: 400 })
  }
  if (!principal || [...principal].length > 255) return new Response(null, { status: 403 })

  let outcomeUnknown = false
  let businessId: string | undefined
  try {
    signal.throwIfAborted()
    const { businesses } = ctx.asService
    try {
      const result = await businesses.call('records.business.lookup', {
        body: { selector: 'registration-number', values: { registrationNumber } },
        query: { accessProfile },
        signal,
      })
      businessId = result.data.data.recordId
      if (typeof businessId !== 'string' || !attemptKey.test(businessId)) {
        throw new Error('BReg did not return a business Record ID.')
      }
    } catch (error) {
      if (!refusal(error, 404, 'lookup.unresolved')) throw error
    }
    signal.throwIfAborted()
    if (businessId !== undefined) {
      const idempotencyKey = ctx.idempotencyKey('claim-business')
      outcomeUnknown = true
      try {
        await businesses.invoke('claim-business', { businessId, proof, principal }, {
          accessProfile, idempotencyKey, signal,
        })
        signal.throwIfAborted()
        return Response.json({ recordId: businessId })
      } catch (error) {
        if (error instanceof RegistryError) outcomeUnknown = error.outcomeUnknown
        if (!refusal(error, 412, 'precondition.failed')) throw error
      }
    }

    // The host inserts a call-specific trace into FunctionProblem bodies. A
    // normal Response preserves the fixed bytes after a confirmed refusal.
    let delay = Math.ceil(refusalFloorMs - (clock.now() - started))
    while (delay > 0) {
      await clock.sleep(delay, signal)
      delay = Math.ceil(refusalFloorMs - (clock.now() - started))
    }
    signal.throwIfAborted()
    return Response.json({ message: 'The business could not be claimed.' }, { status: 422 })
  } catch {
    throw new FunctionProblem(502, 'function.claim-unavailable', 'The claim outcome is unavailable.', { outcomeUnknown })
  }
}
