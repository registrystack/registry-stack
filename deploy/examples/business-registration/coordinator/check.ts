import { defineFunction } from '../../generated/server.js'

export default defineFunction('coordinator-check', async (request, ctx) => {
  if (ctx.caller.kind !== 'service') return new Response(null, { status: 403 })
  if (ctx.caller.via === 'machine' && ctx.caller.clientId === 'register-business-functions-caller') {
    return new Response(null, { status: 204 })
  }
  if (ctx.caller.via !== 'coordinator' || ctx.caller.clientId !== 'reference-coordinator-functions') {
    return new Response(null, { status: 403 })
  }
  const input = await request.json()
  if (input?.caller !== 'reference-coordinator') return new Response(null, { status: 400 })
  return Response.json({ message: 'Coordinator admitted by Session.' })
})
