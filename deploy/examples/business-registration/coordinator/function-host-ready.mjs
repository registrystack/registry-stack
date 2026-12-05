// Waits until the function host's Coordinator listener serves, seen from the
// products' namespace where the Coordinator calls it: a call without the host
// key answers 401 there. It holds no key and sends no body, so the call runs no
// function. Its arguments, the listener's origin and the seconds to wait, are
// for tests.
import { setTimeout as pause } from 'node:timers/promises'

const [origin = 'http://127.0.0.1:8301', seconds = '30'] = process.argv.slice(2)
const url = new URL('/api/functions/register-business', origin)

async function waitForListener() {
  const deadline = Date.now() + Number(seconds) * 1000
  let failure
  do {
    try {
      const response = await fetch(url, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(1500),
      })
      await response.arrayBuffer()
      if (response.status === 401) return true
      failure = 'HTTP ' + response.status
    } catch (error) {
      failure = error.cause?.code ?? error.name
    }
    await pause(Math.max(0, Math.min(500, deadline - Date.now())))
  } while (Date.now() < deadline)
  console.error("The function host's Coordinator listener did not answer 401: " + failure)
  return false
}

if (!(await waitForListener())) process.exitCode = 1
