import { setTimeout as pause } from 'node:timers/promises'

// Acceptance queues the notice. The dispatcher delivers it independently.
const deadline = performance.now() + 30_000
let messages
for (;;) {
  const response = await fetch('http://127.0.0.1:8025/api/v1/messages', { signal: AbortSignal.timeout(5_000) })
  if (!response.ok) throw new Error('Mailpit answered HTTP ' + response.status)
  messages = (await response.json()).messages
  if (messages.length) break
  if (performance.now() >= deadline) throw new Error('The accepted notice did not reach Mailpit.')
  await pause(250)
}
console.log(JSON.stringify(messages.map(item => ({ to: item.To.map(to => to.Address), subject: item.Subject }))))
