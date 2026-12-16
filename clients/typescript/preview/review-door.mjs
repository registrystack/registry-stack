// SPDX-License-Identifier: Apache-2.0

import { createServer, request as httpRequest, ServerResponse } from 'node:http'
import { callTraceparent, newCallId } from './call-pass.mjs'

const sourcePrefix = '/source'
const maximumResponseBytes = 4 * 1024 * 1024
const upstreamTimeoutMilliseconds = 10_000
const problemType = 'https://id.registrystack.org/problems/registry-platform/session/'
const callContextHeaders = ['registry-acting-for', 'registry-acting-for-actor', 'txn-token']
const hopHeaders = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection',
  'te', 'trailer', 'transfer-encoding', 'upgrade',
])
const requestHeadersToRemove = new Set([
  'host', 'authorization', 'cookie', 'expect', 'content-length',
  'registry-source-authorization', 'registry-source-profile', 'registry-function-authority',
  'registry-declaration-digest', 'registry-bundle-digest', 'registry-function-status',
  ...callContextHeaders,
])
const responseHeadersToRemove = new Set([
  'authorization', 'set-cookie', 'registry-session-answer', 'registry-session-status',
  'registry-source-authorization', 'x-envoy-auth-headers-to-remove',
  ...callContextHeaders,
])

function loopbackOrigin(value) {
  const url = typeof value === 'string' ? URL.parse(value) : null
  if (url?.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.origin !== value
    || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new TypeError('The review source must be an exact IPv4 loopback HTTP origin with an explicit port.')
  }
  return Object.freeze({ hostname: '127.0.0.1', port: Number(url.port), origin: url.origin })
}

function problem(status, kind, title) {
  return new Response(JSON.stringify({
    type: problemType + kind, title, status, code: 'session.' + kind,
  }), {
    status,
    headers: {
      'cache-control': 'no-store',
      'content-type': 'application/problem+json',
      'registry-session-answer': '1',
    },
  })
}

function unavailable() {
  return problem(503, 'unavailable', 'Session service unavailable')
}

function excludedHeaders(headers, removed, stripCalls) {
  return new Set([
    ...hopHeaders,
    ...removed,
    ...(headers.connection ?? '').toLowerCase().split(',').map(part => part.trim()).filter(Boolean),
    ...Object.keys(headers).filter(name => stripCalls && name.startsWith('registry-call-')),
    ...Object.keys(headers).filter(name => name.startsWith('registry-run-')),
  ])
}

function forwardedRequestHeaders(headers, authorization) {
  const excluded = excludedHeaders(headers, requestHeadersToRemove, true)
  return {
    ...Object.fromEntries(Object.entries(headers).filter(([name]) => !excluded.has(name))),
    authorization,
  }
}

function forwardedResponseHeaders(headers) {
  const excluded = excludedHeaders(headers, responseHeadersToRemove, true)
  return Object.fromEntries(Object.entries(headers).filter(([name]) => !excluded.has(name)))
}

function requestSource(target, method, path, headers) {
  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (action, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      action(value)
    }
    const outgoing = httpRequest({
      hostname: target.hostname,
      port: target.port,
      method,
      path,
      headers,
      agent: false,
    }, incoming => {
      const chunks = []
      let length = 0
      incoming.on('data', chunk => {
        length += chunk.length
        if (length > maximumResponseBytes) {
          incoming.destroy(new Error('The review source answer exceeded its size limit.'))
          return
        }
        chunks.push(chunk)
      })
      incoming.once('error', error => finish(reject, error))
      incoming.once('end', () => finish(resolve, {
        status: incoming.statusCode ?? 502,
        headers: forwardedResponseHeaders(incoming.headers),
        body: Buffer.concat(chunks, length),
      }))
    })
    outgoing.once('error', error => finish(reject, error))
    const timer = setTimeout(() => outgoing.destroy(new Error('The review source request timed out.')), upstreamTimeoutMilliseconds)
    outgoing.end()
  })
}

async function writeResponse(response, answer, method) {
  const headers = Object.fromEntries(answer.headers)
  for (const name of callContextHeaders) delete headers[name]
  const body = method === 'HEAD' ? Buffer.alloc(0) : Buffer.from(await answer.arrayBuffer())
  response.writeHead(answer.status, headers).end(body)
}

function checkedBearer(headers) {
  if (!(headers instanceof Headers)) return undefined
  const authorization = headers.get('authorization')
  return typeof authorization === 'string' && /^Bearer [\x21-\x2b\x2d-\x7e]+$/u.test(authorization)
    ? authorization
    : undefined
}

async function trackedSourceRequest(target, request, path, headers) {
  const send = () => requestSource(target, request.method, path, headers)
  const tracker = globalThis[Symbol.for('@registrystack/client/functions/dispatch')]
  if (tracker === undefined) return send()
  const [, traceId] = /^00-((?!0{32})[0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/u.exec(headers.traceparent ?? '') ?? []
  headers.traceparent = callTraceparent(traceId ?? newCallId())
  return tracker.sendOwned(headers.traceparent, send)
}

export async function startSessionReviewRelay({ port, fd, source, session, log = console.error }) {
  const target = loopbackOrigin(source)
  if (typeof session?.reviewCheck !== 'function') throw new TypeError('The review relay needs a Session review-check client.')

  async function review(request, response) {
    try {
      if ((request.headersDistinct.authorization?.length ?? 0) > 1) {
        return writeResponse(response, problem(403, 'refused', 'Forbidden'), request.method)
      }
      const decision = await session.reviewCheck({
        method: request.method,
        target: request.url,
        headers: new Headers(request.headers),
      })
      if (decision?.kind === 'answer' && decision.response instanceof Response) {
        return writeResponse(response, decision.response, request.method)
      }
      const authorization = decision?.kind === 'allow' ? checkedBearer(decision.headers) : undefined
      if (authorization === undefined || !request.url.startsWith(sourcePrefix + '/')) {
        log('Preview review relay refused an unusable Session answer.')
        return writeResponse(response, unavailable(), request.method)
      }
      const headers = forwardedRequestHeaders(request.headers, authorization)
      const upstream = await trackedSourceRequest(target, request, request.url.slice(sourcePrefix.length), headers)
      response.writeHead(upstream.status, upstream.headers).end(request.method === 'HEAD' ? undefined : upstream.body)
    } catch {
      log('Preview review relay unavailable.')
      if (response.destroyed) return
      if (response.headersSent) response.destroy()
      else await writeResponse(response, unavailable(), request.method)
    }
  }

  const server = createServer((request, response) => {
    request.resume()
    void review(request, response)
  })
  server.on('connect', (request, socket) => {
    const response = new ServerResponse(request)
    response.assignSocket(socket)
    response.setHeader('connection', 'close')
    response.once('finish', () => socket.end())
    socket.once('error', () => response.destroy())
    void review(request, response)
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(fd === undefined ? { host: '127.0.0.1', port } : { fd }, resolve)
  })
  const bound = server.address()
  if (bound.address !== '127.0.0.1' || (fd !== undefined && bound.port !== port)) {
    await new Promise(resolve => server.close(resolve))
    throw new Error('The bound review relay does not match the preview run.')
  }
  return {
    origin: 'http://127.0.0.1:' + bound.port,
    close: () => new Promise((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve())
      server.closeAllConnections()
    }),
  }
}
