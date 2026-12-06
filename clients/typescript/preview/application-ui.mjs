// SPDX-License-Identifier: Apache-2.0
import { createServer, request } from 'node:http'
import { pipeline } from 'node:stream/promises'
import { createDevUiForwarder, devUiRequestPath, endToEndHeaders, rejectUpgrade, relayWebSocket } from './dev-ui.mjs'

const timeout = 30_000
const reserved = ['/api', '/registry', '/_rstack', '/session']
const under = (path, base) => path === base || path.startsWith(base + '/')

function applicationHeaders(incoming) {
  const headers = endToEndHeaders(incoming.headers)
  // Origin, Host and cookies are evaluated by the application itself.
  for (const name of ['host', 'origin', 'cookie']) {
    const values = incoming.headersDistinct[name]
    if (values) headers[name] = values.length === 1 ? values[0] : values
  }
  return headers
}

async function relayApplication(incoming, outgoing, application) {
  const relay = request(application, { method: incoming.method, path: incoming.url, headers: applicationHeaders(incoming), timeout })
  relay.on('timeout', () => relay.destroy())
  outgoing.once('close', () => { if (!outgoing.writableFinished) relay.destroy() })
  const response = new Promise((resolve, reject) => relay.once('response', resolve).once('error', reject))
  const upload = pipeline(incoming, relay)
  await Promise.all([upload, response.then(async upstream => {
    outgoing.writeHead(upstream.statusCode, endToEndHeaders(upstream.headers))
    await pipeline(upstream, outgoing)
  })])
}

export async function startApplicationUi({ port, application, frontend, callbackPath, healthPath }) {
  if (application.hostname !== '127.0.0.1' || application.protocol !== 'http:' || application.href !== application.origin + '/') {
    throw new Error('Expected the private application on HTTP loopback.')
  }
  const base = frontend.pathname.replace(/\/$/u, '')
  if (!/^\/[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/u.test(base)
    || reserved.some(path => under(base, path) || under(path, base))) {
    throw new Error('Application ui.dev.url needs a dedicated page path such as /staff/.')
  }
  const devUi = createDevUiForwarder(frontend, timeout, { application: true })
  function frontendPath(url) {
    const path = devUiRequestPath(url)
    return path !== undefined && path !== callbackPath && path !== healthPath && under(path, base)
      && !/(?:^|\/)\.{1,2}(?:\/|$)|\/\/|%(?:2f|5c|2e|25|00)/iu.test(path)
  }
  let origin
  function ownHost(incoming) {
    return incoming.headers.host === new URL(origin).host && incoming.headersDistinct.host?.length === 1
  }
  const applicationSockets = new Set()
  const server = createServer({ headersTimeout: timeout, requestTimeout: timeout }, (incoming, outgoing) => {
    if (!ownHost(incoming)) {
      outgoing.writeHead(403, { connection: 'close' }).end()
      return
    }
    if (devUiRequestPath(incoming.url) === undefined) {
      outgoing.writeHead(400, { connection: 'close' }).end()
      return
    }
    const page = ['GET', 'HEAD'].includes(incoming.method) && frontendPath(incoming.url)
    const answer = page ? devUi.page(incoming, outgoing, origin) : relayApplication(incoming, outgoing, application)
    answer.catch(() => {
      if (outgoing.destroyed) return
      if (outgoing.headersSent) outgoing.destroy()
      else outgoing.writeHead(502, { connection: 'close' }).end('Local application unavailable')
    })
  })
  server.on('upgrade', (incoming, socket, head) => {
    if (!ownHost(incoming) || devUiRequestPath(incoming.url) === undefined
      || incoming.method !== 'GET' || incoming.headers.upgrade?.toLowerCase() !== 'websocket') {
      rejectUpgrade(socket, 403)
      return
    }
    if (frontendPath(incoming.url)) {
      if (incoming.headersDistinct.origin?.length !== 1 || incoming.headers.origin !== origin) {
        rejectUpgrade(socket, 403)
        return
      }
      devUi.upgrade(incoming, socket, head)
      return
    }
    const headers = { ...applicationHeaders(incoming), connection: 'Upgrade', upgrade: 'websocket' }
    const relay = request(application, { path: incoming.url, headers, timeout })
    relay.on('timeout', () => relay.destroy())
    relayWebSocket(relay, socket, head, applicationSockets, true)
  })
  server.setTimeout(timeout, socket => socket.destroy())
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', resolve)
  })
  origin = 'http://127.0.0.1:' + server.address().port
  return {
    origin,
    close() {
      devUi.close()
      for (const socket of applicationSockets) socket.destroy()
      return new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
    },
  }
}
