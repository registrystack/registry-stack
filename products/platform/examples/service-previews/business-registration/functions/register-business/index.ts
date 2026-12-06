import { RegistryError } from '@registrystack/client/core'
import { defineFunction, FunctionProblem } from '../../generated/server.js'
import { prepare } from './prepare.js'
import { makeRegistrationHandler } from './register.js'

// rstack dev and the reference host both run this default export: it prepares the input and
// calls BReg through the generated client.
export default defineFunction('register-business', async (request, ctx) => {
  // A registrar registers a business, so a caller that is not a person is refused.
  if (ctx.caller.kind !== 'person') return new Response(null, { status: 403 })
  const { businesses } = ctx.asCaller
  const handler = makeRegistrationHandler(async ({ input: submitted, idempotencyKey }) => {
    const input = prepare(submitted)
    try {
      const result = await businesses.invoke('register-business', input, {
        accessProfile: 'business-registrar',
        idempotencyKey,
      })
      const recordId = result.data.results.business?.recordId
      if (!recordId) throw new Error('BReg returned no registered business.')
      return { recordId }
    } catch (error) {
      if (error instanceof RegistryError && error.kind === 'refused' && !error.outcomeUnknown && error.status &&
          error.status >= 400 && error.status < 500 && error.status !== 401 && error.status !== 429) {
        throw new FunctionProblem(error.status, 'function.product-refused', 'BReg refused the registration.', {
          outcomeUnknown: false,
        })
      }
      throw error
    }
  })

  return handler(request)
})
