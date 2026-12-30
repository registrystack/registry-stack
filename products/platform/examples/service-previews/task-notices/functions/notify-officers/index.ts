import { defineFunction } from '../../generated/server.js'
import mailboxes from './mailboxes.json' with { type: 'json' }
import { notice } from './notice.ts'

// Session has checked the signature before this runs. Casework repeats an
// event with the same ID until it gets a 2xx answer. The Notifications client
// uses that ID as the idempotency key, so a repeated event sends no second
// email.
export default defineFunction('notify-officers', async (request, ctx) => {
  const message = notice(await request.json(), mailboxes)
  if ('refused' in message) {
    ctx.log.error(message.refused)
    return Response.json({ message: message.refused }, { status: 422 })
  }
  await ctx.asService.notifications.call('submitMessage', { body: message })
  return new Response(null, { status: 204 })
})
