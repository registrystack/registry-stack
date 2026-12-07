import { request, STATUS_CODES } from 'node:http'
import { isIP } from 'node:net'
import { pipeline } from 'node:stream/promises'

const pageHeaders = new Set([
  'accept', 'accept-encoding', 'accept-language', 'if-modified-since', 'if-none-match', 'if-range', 'range',
  'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-user', 'user-agent',
])
const upgradeHeaders = new Set([
  'origin', 'sec-websocket-extensions', 'sec-websocket-key', 'sec-websocket-protocol', 'sec-websocket-version',
])
const connectionHeaders = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
])
const assetMediaTypes = new Set([
  'application/javascript', 'text/javascript', 'text/css',
  'image/png', 'image/svg+xml', 'image/x-icon',
  'font/otf', 'font/ttf', 'font/woff', 'font/woff2',
])
const scriptMediaTypes = new Set(['application/javascript', 'text/javascript'])

function connectionTokens(value) {
  return new Set(value?.toLowerCase().split(',').map(token => token.trim()))
}

export function endToEndHeaders(headers) {
  const tokens = connectionTokens(headers.connection)
  return Object.fromEntries(Object.entries(headers).filter(([name]) => !connectionHeaders.has(name) && !tokens.has(name)))
}

function requestHeaders(request, upgrade) {
  const tokens = connectionTokens(request.headers.connection)
  const headers = Object.create(null)
  for (const [name, value] of Object.entries(request.headers)) {
    if (!tokens.has(name) && (pageHeaders.has(name) || (upgrade && upgradeHeaders.has(name)))) headers[name] = value
  }
  if (upgrade) {
    headers.connection = 'Upgrade'
    headers.upgrade = 'websocket'
  }
  return headers
}

function answerHeaders(response, endpoint, browserOrigin, application) {
  const tokens = connectionTokens(response.headers.connection)
  const headers = Object.create(null)
  for (const [name, value] of Object.entries(response.headers)) {
    if (connectionHeaders.has(name) || tokens.has(name) || name === 'set-cookie') continue
    if (application && ['service-worker-allowed', 'clear-site-data'].includes(name)) continue
    headers[name] = value
  }
  const location = headers.location
  if (location?.startsWith('http:') || location?.startsWith('//')) {
    const target = URL.parse(location, endpoint)
    if (target?.origin === endpoint.origin) {
      headers.location = browserOrigin + target.pathname + target.search + target.hash
    }
  }
  return headers
}

function assetAnswer(response, script) {
  if (response.statusCode === 304) return true
  const values = response.headersDistinct['content-type']
  if (values?.length !== 1) return false
  const mediaType = values[0].split(';', 1)[0].trim().toLowerCase()
  return (script ? scriptMediaTypes : assetMediaTypes).has(mediaType)
}

export function devUiRequestPath(target) {
  const path = target.split('?', 1)[0]
  if (!path.startsWith('/') || path.startsWith('//') || target.length > 8192 || /[\\#\s]/u.test(target)) return undefined
  return path
}

export function rejectUpgrade(socket, status) {
  socket.end('HTTP/1.1 ' + status + ' ' + STATUS_CODES[status] + '\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
}

export function createDevUiForwarder(configuredUrl, timeout, { application = false } = {}) {
  // The supervisor supplies a parsed URL. Take a private snapshot so the
  // listener keeps the same target even if the caller changes its URL object.
  const endpoint = configuredUrl instanceof URL ? new URL(configuredUrl) : null
  const host = endpoint?.hostname
  if (endpoint?.protocol !== 'http:' || !(host === 'localhost' || host === '[::1]' || (isIP(host) === 4 && host.startsWith('127.')))
    || endpoint.username || endpoint.password || /[?#]|%(?![\da-f]{2})/iu.test(endpoint.href)) {
    throw new Error('Expected a local dev UI URL using HTTP on loopback, without credentials, a query or a fragment.')
  }

  const sockets = new Set()
  function dispatch(incoming, upgrade = false) {
    const path = incoming.url.split('?', 1)[0]
    // Frameworks with a base path already emit asset and HMR URLs under
    // that path. The actor root is the entry point at the declared URL.
    const target = path === '/' ? endpoint.pathname + incoming.url.slice(1) : incoming.url
    const relay = request(endpoint, {
      method: incoming.method, path: target, headers: requestHeaders(incoming, upgrade), timeout,
    })
    relay.on('timeout', () => relay.destroy(new Error('The local dev UI did not answer in time.')))
    return relay
  }

  return {
    isHmr(incoming) {
      const protocols = incoming.headersDistinct['sec-websocket-protocol']
      return devUiRequestPath(incoming.url) === endpoint.pathname
        && protocols?.length === 1 && protocols[0] === 'vite-hmr'
    },

    async page(incoming, outgoing, browserOrigin, { asset = false, script = false } = {}) {
      const relay = dispatch(incoming)
      outgoing.once('close', () => {
        if (!outgoing.writableFinished) relay.destroy()
      })
      let upstream
      try {
        upstream = await new Promise((resolve, reject) => {
          relay.once('response', resolve).once('error', reject)
          relay.once('upgrade', (_response, socket) => {
            socket.destroy()
            reject(new Error('The local dev UI unexpectedly upgraded a page request.'))
          })
          relay.end()
        })
      } catch {
        if (!outgoing.destroyed) {
          outgoing.writeHead(502, { connection: 'close', 'content-type': 'text/plain; charset=utf-8' })
          outgoing.end('Local dev UI unavailable')
        }
        return
      }
      if (asset && !assetAnswer(upstream, script)) {
        upstream.destroy()
        outgoing.writeHead(404, { 'content-length': '0' }).end()
        return
      }
      outgoing.writeHead(upstream.statusCode, answerHeaders(upstream, endpoint, browserOrigin, application))
      // pipeline closes both sides on a partial response or client abort.
      await pipeline(upstream, outgoing)
    },

    upgrade(incoming, client, clientHead, { viteHmr = false } = {}) {
      relayWebSocket(dispatch(incoming, true), client, clientHead, sockets, false, viteHmr ? 'vite-hmr' : undefined)
    },

    close() {
      for (const socket of sockets) socket.destroy()
    },
  }
}

export function relayWebSocket(relay, client, clientHead, sockets, application = false, expectedProtocol) {
  client.setTimeout(0)
  sockets.add(client)
  client.on('error', () => client.destroy())
  client.once('close', () => {
    sockets.delete(client)
    relay.destroy()
  })
  const unavailable = () => {
    if (!client.destroyed && !client.writableEnded) rejectUpgrade(client, 502)
  }
  relay.once('response', response => {
    response.destroy()
    if (application && !client.destroyed && !client.writableEnded) rejectUpgrade(client, response.statusCode)
    else unavailable()
  })
  relay.once('error', unavailable)
  relay.once('upgrade', (response, upstream, upstreamHead) => {
    const protocols = response.headersDistinct['sec-websocket-protocol']
    if (client.destroyed || response.statusCode !== 101 || response.headers.upgrade?.toLowerCase() !== 'websocket'
      || (expectedProtocol !== undefined && (protocols?.length !== 1 || protocols[0] !== expectedProtocol))) {
      upstream.destroy()
      unavailable()
      return
    }
    upstream.setTimeout(0)
    client.once('close', () => upstream.destroy())
    upstream.once('error', () => client.destroy())
    upstream.once('close', () => client.destroy())
    let handshake = 'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'
    const tokens = connectionTokens(response.headers.connection)
    for (const [name, values] of Object.entries(response.headersDistinct)) {
      if (connectionHeaders.has(name) || tokens.has(name)) continue
      if (!application && !['sec-websocket-accept', 'sec-websocket-extensions', 'sec-websocket-protocol'].includes(name)) continue
      for (const value of values) handshake += name + ': ' + value + '\r\n'
    }
    client.write(handshake + '\r\n')
    if (upstreamHead.length) client.write(upstreamHead)
    if (clientHead.length) upstream.write(clientHead)
    client.pipe(upstream).pipe(client)
  })
  relay.end()
}
