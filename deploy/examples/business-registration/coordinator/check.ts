import { defineFunction } from '../../generated/server.js'

export default defineFunction('coordinator-check', async (request, ctx) => {
  if (ctx.caller.kind !== 'service' || ctx.caller.via !== 'coordinator') {
    return new Response(null, { status: 403 })
  }
  const input = await request.json()
  if (input?.caller !== 'reference-coordinator') return new Response(null, { status: 400 })
  return Response.json({ message: 'Coordinator admitted by Session.' })
})
