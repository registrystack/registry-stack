import { serve } from 'srvx/node'

export const maxRequestBodySize = 32_768

export async function startFunctionHost(handlers, { authorize }) {
  if (typeof authorize !== 'function') throw new TypeError('The private function host requires an authorization check.')
  const server = serve({
    hostname: '127.0.0.1',
    port: 0,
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
