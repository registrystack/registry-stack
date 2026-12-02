import { RegistryError } from '@registrystack/client/core'
import { defineFunction } from '../../generated/server.js'
import { prepare } from './prepare.js'
import { makeRegistrationHandler } from './register.js'

// The reference host imports only this export. Under rstack dev, the default export below
// prepares the input the same way and calls BReg through the preview's own client.
export { prepare }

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
