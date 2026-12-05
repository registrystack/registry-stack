import { createHash, randomUUID, timingSafeEqual } from 'node:crypto'
import { serve } from 'srvx/node'
import { functionCallHeaders, functionTimeoutFor } from './call-pass.mjs'

export const maxRequestBodySize = 1024 * 1024

const hostKeyPattern = /^[A-Za-z0-9_-]{32,256}$/u

const keyDigest = value => createHash('sha256').update(value).digest()

// Compares fixed-size digests, so the time taken does not depend on the
// presented value's length or on where it differs from the key.
function same(value, expected) {
  return timingSafeEqual(keyDigest(value ?? ''), expected)
}

// The run's function host key admits two callers: the preview gateway, which
// sends the call's pass and names the key in its own header, and Coordinator,
// which presents the key itself as its bearer credential. The check answers
// which caller it admitted, or false.
export function functionHostAuthorizer(key) {
  if (typeof key !== 'string' || !hostKeyPattern.test(key)) {
    throw new TypeError('The function host needs a run host key.')
  }
  const relayed = keyDigest(key)
  const bearer = keyDigest('Bearer ' + key)
  return request => {
    const header = request.headers.get('x-registry-preview-function')
    if (header === null) return same(request.headers.get('authorization'), bearer) && 'coordinator'
    return same(header, relayed) && 'gateway'
  }
}

// The handler's answer, or 504 once the call's deadline passes. The handler
// keeps running in this process, and its later answer is dropped.
async function answerInTime(answer, timeoutMs, onLate) {
  let timer
  const late = new Promise(resolve => { timer = setTimeout(resolve, timeoutMs, null) })
  try {
    const result = await Promise.race([answer, late])
    if (result !== null) return result
    onLate()
    return new Response('Function timed out', { status: 504 })
  } finally {
    clearTimeout(timer)
  }
}

// The gateway reaches every function but those in `coordinatorOnly`, which no
// page calls. Coordinator reaches only those in `machineFunctions`, which
// declare a machine caller.
export async function startFunctionHost(handlers, {
  authorize, coordinatorOnly, machineFunctions, port = 0, functionTimeouts, log = message => console.error(message),
}) {
  const timeoutFor = functionTimeoutFor(functionTimeouts)
  if (typeof authorize !== 'function') throw new TypeError('The private function host requires an authorization check.')
  if (!(coordinatorOnly instanceof Set)) throw new TypeError('The private function host requires a Coordinator-only function set.')
  if (!(machineFunctions instanceof Set)) {
    throw new TypeError('The private function host requires the set of functions Coordinator may call.')
  }
  const server = serve({
    hostname: '127.0.0.1',
    port,
    silent: true,
    gracefulShutdown: false,
    maxRequestBodySize,
    error(error) {
      if (error?.code === 'ERR_BODY_TOO_LARGE') return new Response('Payload Too Large', { status: 413 })
      log('A preview function could not complete its request.')
      return new Response('Function unavailable', { status: 500 })
    },
    async fetch(request) {
      const path = new URL(request.url).pathname
      // A function serves its own path and any path below it, with any method.
      const name = /^\/functions\/([a-z][a-z0-9_-]{0,63})(?:\/|$)/u.exec(path)?.[1]
      const handler = handlers.get(name)
      if (!handler) return new Response('Not Found', { status: 404 })
      const caller = authorize(request)
      if (caller !== 'coordinator' && caller !== 'gateway') {
        return new Response('Caller required', { status: 401 })
      }
      if (caller === 'gateway' ? coordinatorOnly.has(name) : !machineFunctions.has(name)) {
        return new Response('Not Found', { status: 404 })
      }
      const { headers } = request
      headers.delete('x-registry-preview-function')
      headers.delete('authorization')
      // Coordinator reaches the host directly with the run key, not through a
      // gateway, so it carries no pass. Its call headers are the host's own.
      if (caller === 'coordinator') {
        for (const header of Object.values(functionCallHeaders)) headers.delete(header)
        headers.set(functionCallHeaders.caller, 'coordinator')
        headers.set(functionCallHeaders.id, randomUUID())
        headers.set(functionCallHeaders.deadline, String(Date.now() + timeoutFor(name)))
      }
      const call = 'Function ' + name + ' call ' + headers.get(functionCallHeaders.id)
      try {
        return await answerInTime(Promise.resolve().then(() => handler(request)), timeoutFor(name),
          () => log(call + ' did not answer in time.'))
      } catch {
        log(call + ' failed.')
        return new Response('Function unavailable', { status: 500 })
      }
    },
  })
  await server.ready()
  return { origin: new URL(server.url).origin, close: () => server.close(true) }
}
