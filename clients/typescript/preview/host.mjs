import { timingSafeEqual } from 'node:crypto'
import { serve } from 'srvx/node'

export const maxRequestBodySize = 32_768

const hostKeyPattern = /^[A-Za-z0-9_-]{32,256}$/u

function same(value, expected) {
  const given = Buffer.from(value ?? '')
  return given.length === expected.length && timingSafeEqual(given, expected)
}

// The run's function host key admits two callers: the preview gateway, which
// relays the page's principal and names the key in its own header, and
// Coordinator, which presents the key itself as its bearer credential. No
// product accepts the key, so a function called by Coordinator holds no
// record authority.
export function functionHostAuthorizer(key) {
  if (typeof key !== 'string' || !hostKeyPattern.test(key)) {
    throw new TypeError('The function host needs a run host key.')
  }
  const relayed = Buffer.from(key)
  const bearer = Buffer.from('Bearer ' + key)
  return request => {
    const header = request.headers.get('x-registry-preview-function')
    return header === null
      ? same(request.headers.get('authorization'), bearer)
      : same(header, relayed)
  }
}

export async function startFunctionHost(handlers, { authorize, port = 0 }) {
  if (typeof authorize !== 'function') throw new TypeError('The private function host requires an authorization check.')
  const server = serve({
    hostname: '127.0.0.1',
    port,
    silent: true,
    gracefulShutdown: false,
    maxRequestBodySize,
    error(error) {
      if (error?.code === 'ERR_BODY_TOO_LARGE') return new Response('Payload Too Large', { status: 413 })
      console.error('A preview function could not complete its request.')
      return new Response('Function unavailable', { status: 500 })
    },
    fetch(request) {
      const path = new URL(request.url).pathname
      const name = /^\/functions\/([a-z][a-z0-9_-]{0,63})$/u.exec(path)?.[1]
      const handler = handlers.get(name)
      if (request.method !== 'POST' || !handler) return new Response('Not Found', { status: 404 })
      if (!/^Bearer [A-Za-z0-9._-]+$/u.test(request.headers.get('authorization') ?? '') ||
        !authorize(request)) {
        return new Response('Caller required', { status: 401 })
      }
      request.headers.delete('x-registry-preview-function')
      return handler(request)
    },
  })
  await server.ready()
  return { origin: new URL(server.url).origin, close: () => server.close(true) }
}
