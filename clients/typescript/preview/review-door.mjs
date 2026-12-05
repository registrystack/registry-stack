// SPDX-License-Identifier: Apache-2.0

import { createHash } from 'node:crypto'
import { createServer, request as httpRequest, ServerResponse } from 'node:http'
import { callTraceparent, newCallId } from './call-pass.mjs'

const sourcePrefix = '/source'
const registry = '/v1/registry'
const batch = '/v1/proposals/review-context'
const context = '/v1/proposals/{id}/review-context'
const problems = {
  401: ['expired', 'Session expired'],
  403: ['refused', 'Forbidden'],
  503: ['unavailable', 'Session service unavailable'],
}

function problem(response, status) {
  const [kind, title] = problems[status]
  const body = JSON.stringify({
    type: 'https://id.registrystack.org/problems/registry-platform/session/' + kind,
    title, status, code: 'session.' + kind,
  })
  response.writeHead(status, {
    'cache-control': 'no-store',
    'content-type': 'application/problem+json',
    'content-length': Buffer.byteLength(body),
    'registry-session-answer': '1',
  }).end(body)
}

function sourceRead(path) {
  if (!path.startsWith(sourcePrefix + '/') || /[\\;]|%(?:2f|5c|2e|25|00)/iu.test(path)) return
  const source = path.slice(sourcePrefix.length)
  if (source === registry || source === batch) return source
  const [, id] = /^\/v1\/proposals\/([^/]+)\/review-context$/u.exec(source) ?? []
  if (id && id !== '.' && id !== '..') return context
}

function permitsQuery(query, route, profile) {
  const seen = new Set()
  for (const pair of query.split('&')) {
    if (!pair.includes('=')) return false
    // The initial question mark belongs to the query value here, just as in
    // Session's form decoder. A synthetic first pair prevents its removal.
    const [, [name, value]] = new URLSearchParams('=&' + pair)
    const valid = name === 'accessProfile' && value === profile
      || name === 'include' && route === context && ['answers', 'messages'].includes(value)
      || name === 'ids' && route === batch && value.split(',', 101).length <= 100
    const key = name === 'include' ? name + ':' + value : name
    if (!valid || seen.has(key)) return false
    seen.add(key)
  }
  return seen.has('accessProfile')
}

const hopHeaders = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te',
  'trailer', 'transfer-encoding', 'upgrade']
const requestHeadersToRemove = [
  'host', 'authorization', 'cookie', 'expect', 'content-length',
  'registry-source-authorization', 'registry-source-profile', 'registry-function-authority',
  'registry-declaration-digest', 'registry-bundle-digest', 'registry-function-status',
  'registry-run-id', 'registry-run-step', 'registry-run-attempt', 'registry-run-timeout',
]
const responseHeadersToRemove = ['registry-session-answer', 'registry-source-authorization']

function forwardedHeaders(headers, removed, stripCall = false) {
  const excluded = new Set([...hopHeaders, ...removed,
    ...(headers.connection ?? '').toLowerCase().split(',').map(part => part.trim())])
  return Object.fromEntries(Object.entries(headers)
    .filter(([name]) => !excluded.has(name) && !(stripCall && name.startsWith('registry-call-'))))
}

// The peer address is supplied by the run. Keep the admitted request target
// byte-for-byte after prefix removal. Do not follow upstream redirects.
async function relay(request, response, target, path, authorization, unavailable) {
  const headers = { ...forwardedHeaders(request.headers, requestHeadersToRemove, true), authorization }
  const send = async () => {
    const outgoing = httpRequest(target, {
      method: request.method, path, headers, signal: AbortSignal.timeout(10_000),
    }, upstream => {
      response.writeHead(upstream.statusCode, forwardedHeaders(upstream.headers, responseHeadersToRemove))
      upstream.on('error', unavailable)
      upstream.pipe(response)
    })
    response.on('close', () => outgoing.destroy())
    outgoing.on('error', unavailable)
    outgoing.end()
  }
  const tracker = globalThis[Symbol.for('@registrystack/client/functions/dispatch')]
  if (tracker === undefined) return send()
  // This private relay belongs to the host. A fresh span identifies only
  // this hop to the binding's native HTTP diagnostics.
  const [, traceId] = /^00-((?!0{32})[0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/u.exec(headers.traceparent ?? '') ?? []
  headers.traceparent = callTraceparent(traceId ?? newCallId())
  return tracker.sendOwned(headers.traceparent, send)
}

// Inspect expiry only on the exact bearers from the run's own file.
async function issuedCredential(load) {
  const authorization = await load()
  const { exp } = JSON.parse(Buffer.from(authorization.split('.')[1], 'base64url').toString('utf8'))
  if (!Number.isSafeInteger(exp)) throw new Error('Expected a preview credential expiry.')
  return { authorization, expires: exp * 1000 }
}

export async function liveReviewSource(load) {
  const { authorization, expires } = await issuedCredential(load)
  return expires > Date.now() ? authorization : undefined
}

// The gateway records the Casework credential it actually uses. Its old
// entries stay usable until their own expiry, including across a refresh
// during an in-flight Casework request.
export function reviewAuthorization(load, now = Date.now) {
  const entries = new Map()
  // Lookup compares SHA-256 digests of run-issued bearers, so its timing
  // reveals no usable bearer. The listener is private to this development run.
  const digest = bearer => createHash('sha256').update(bearer).digest('hex')
  const read = async () => {
    const { authorization, expires } = await issuedCredential(load)
    const current = now()
    for (const [bearer, expiry] of entries) {
      if (expiry <= current) entries.delete(bearer)
    }
    if (expires <= current) return undefined
    entries.set(digest(authorization), expires)
    return authorization
  }
  return {
    read,
    async has(authorization) {
      await read()
      return entries.has(digest(authorization))
    },
  }
}

export async function startReviewDoor({ port, fd, source, profile, actors, log = console.error }) {
  async function review(request, response) {
    const [authorization, duplicate] = request.headersDistinct.authorization ?? []
    if (!authorization || duplicate !== undefined || !/^Bearer [\x21-\x2b\x2d-\x7e]+$/u.test(authorization)) {
      return problem(response, 403)
    }
    let actor
    const unavailable = () => {
      log('Preview review door unavailable' + (actor ? ' for ' + actor.name : '') + '.')
      if (response.destroyed) return
      if (response.headersSent) response.destroy()
      else problem(response, 503)
    }
    try {
      const hits = await Promise.all(actors.map(async candidate => {
        try {
          return await candidate.casework(authorization)
        } catch {
          log('Preview review Casework credential unavailable for ' + candidate.name + '.')
          return false
        }
      }))
      const matching = actors.filter((_, index) => hits[index])
      if (matching.length === 0) return problem(response, 401)
      if (matching.length !== 1) {
        log('Preview review source-swap refused: ambiguous Casework credential.')
        return problem(response, 403)
      }
      actor = matching[0]
      // Session's HTTP URI parser discards fragments before checking the query.
      const target = request.url.split('#', 1)[0]
      const question = target.indexOf('?')
      const route = question < 0 ? undefined : sourceRead(target.slice(0, question))
      if (!actor.breg || !['GET', 'HEAD'].includes(request.method) || !route ||
        !permitsQuery(target.slice(question + 1), route, profile)) {
        log('Preview review source-swap refused for ' + actor.name + '.')
        return problem(response, 403)
      }
      const swapped = await actor.breg()
      if (!await actor.casework(authorization)) return problem(response, 401)
      if (!swapped) return unavailable()
      log('Preview review source-swap for ' + actor.name + ' ' + route + '.')
      await relay(request, response, source, target.slice(sourcePrefix.length), swapped, unavailable)
    } catch {
      unavailable()
    }
  }
  const server = createServer((request, response) => {
    request.resume()
    void review(request, response)
  })
  // Node delivers CONNECT on a separate event. Use the same decision and
  // close the socket after the refusal, without opening a tunnel.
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
    throw new Error('The bound review listener does not match the preview run.')
  }
  return {
    origin: 'http://127.0.0.1:' + bound.port,
    close: () => new Promise((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve())
      server.closeAllConnections()
    }),
  }
}
