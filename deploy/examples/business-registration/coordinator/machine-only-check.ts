import { defineFunction } from '../../generated/server.js'

export default defineFunction('machine-only-check', (_request, { caller }) => {
  const allowed = caller.kind === 'service' && caller.via === 'machine'
    && caller.clientId === 'register-business-functions-caller'
  return new Response(null, { status: allowed ? 204 : 403 })
})
