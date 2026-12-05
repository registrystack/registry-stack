import { RegistryError } from '@registrystack/client/core'
import { defineFunction } from '../../generated/server.js'
import { prepare } from './prepare.js'
import { makeRegistrationHandler } from './register.js'

// rstack dev and the reference host both run this default export: it prepares the input and
// calls BReg through the generated client, which carries the signed-in person's credential.
export default defineFunction(async (request, businesses) => {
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
      if (error instanceof RegistryError && !error.outcomeUnknown && error.status &&
          error.status >= 400 && error.status < 500) {
        return { status: error.status }
      }
      throw error
    }
  })

  return handler(request)
})
