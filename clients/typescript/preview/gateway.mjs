import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { lstat, open, readdir } from 'node:fs/promises'
import { createServer, request as httpRequest } from 'node:http'
import { extname, join } from 'node:path'
import {
  callTraceparent, callerHeader, createCallPasses, functionCallHeaders, functionTimeoutFor, isCallHeader, newCallId, pageCaller,
} from './call-pass.mjs'
import {
  defaultFunctionBodyBytes, functionActors, healthPath, localId, loopbackOrigin, maxPageFunctionTimeoutSeconds, readAuthorization,
} from './config.mjs'
import { coordinatorHeaders, coordinatorRun, machineCaller } from './function-identity.mjs'
import { previewCallerHeader, previewMachineHeader, previewNotStartedHeader } from './host.mjs'
import { sourcePairShapes } from './source-pair.mjs'

const maxResponseSize = 4 * 1024 * 1024
// A page's own product call.
const maxProductBodySize = 32_768
const maxStaticSize = 32 * 1024 * 1024
const timeout = 15_000
// The session service's default send deadline, from a call's arrival to
// Casework's answer.
const sourcePairDeadline = 9_000
// Scheduling rejects unknown query fields. Only these public operations
// select an access profile in the query.
const schedulingProfilePaths = new Set(['/v1/operational/appointments', '/v1/source-busy/apply', '/v1/source-busy/preview'])
const segment = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu
const revision = /^[1-9][0-9]{0,18}$/u
const maximumRevision = '9223372036854775807'
const contentTypes = new Map([
  ['.css', 'text/css; charset=utf-8'],
  ['.html', 'text/html; charset=utf-8'],
  ['.ico', 'image/x-icon'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.mjs', 'text/javascript; charset=utf-8'],
  ['.png', 'image/png'],
  ['.svg', 'image/svg+xml'],
  ['.woff2', 'font/woff2'],
])

class RequestError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

// A route segment that stands for one product-assigned UUID. `{revision}`
// stands for one Record revision number.
const placeholders = new Set(['{recordId}', '{record_id}', '{taskId}', '{runId}', '{requestId}'])

function compilePaths(paths = []) {
  if (!Array.isArray(paths)) throw new Error('Expected a list of preview routes per method.')
  return paths.map((path) => {
    const parts = typeof path === 'string' && path.length <= 256 && path.startsWith('/v1/') ? path.slice(1).split('/') : []
    if (parts.length < 2 || parts.filter(part => placeholders.has(part)).length > 1
      || parts.filter(part => part === '{revision}').length > 1
      || !parts.every(part => segment.test(part) || placeholders.has(part) || part === '{revision}')) {
      throw new Error('Expected an exact /v1/ preview route with at most one {recordId}, {record_id}, {taskId}, {runId} or {requestId} and at most one {revision}.')
    }
    return parts
  })
}

// The exact GET, POST, PUT and DELETE routes one actor may reach on one product.
export function compileRoutes(routes = {}) {
  const compiled = new Map(['GET', 'POST', 'PUT', 'DELETE'].map(method => [method, compilePaths(routes[method.toLowerCase()])]))
  return (method, path) => {
    const parts = path.slice(1).split('/')
    return Boolean(compiled.get(method)?.some(route =>
      route.length === parts.length && route.every((part, index) => {
        const value = parts[index]
        if (placeholders.has(part)) return uuid.test(value)
        if (part === '{revision}') return revision.test(value) && (value.length < maximumRevision.length || value <= maximumRevision)
        return part === value
      }),
    ))
  }
}

// The gateway options for each actor, in plan order. An actor's gateway gets
// only that actor's credential files, and for each product only the routes the
// actor declares for its kind. A function call gets a pass, not a credential:
// its product calls reach only the products it declares that the actor holds
// a credential for. A Casework
// product the run marks `sourcePair` (its context provider reads current
// source data with the reviewer's own BReg credential) also carries the
// actor's BReg credential and profile as the source pair its review routes
// need. A submitted-only project gets none, as its collection routes refuse it.
export function actorGatewayOptions(artifact, actors) {
  const policy = previewPolicy(artifact.preview)
  const kinds = new Map((artifact.routeProducts ?? []).map(product => [product.id, product.kind]))
  kinds.set(artifact.product.id, 'breg')
  const functionProductAliases = new Map((artifact.routeProducts ?? [])
    .filter(product => product.functionReference !== undefined).map(product => [product.functionReference, product.id]))
  const paired = new Set((artifact.routeProducts ?? [])
    .filter(product => product.kind === 'casework' && product.sourcePair === true).map(product => product.id))
  const none = compileRoutes({})
  return actors.map(actor => {
    const routes = policy.actors.get(actor.name)
    const breg = Object.hasOwn(actor.products, artifact.product.id) ? actor.products[artifact.product.id] : undefined
    const products = Object.fromEntries(Object.entries(actor.products).map(([id, product]) => {
      const kind = kinds.get(id)
      return [id, {
        origin: product.baseUrl,
        kind,
        profile: product.profile,
        authorization: () => readAuthorization(product.authorizationFile),
        allows: kind !== undefined && (kind !== 'breg' || id === artifact.product.id) && Object.hasOwn(routes, kind) ? routes[kind] : none,
        ...(paired.has(id) && breg ? { sourcePair: {
          profile: breg.profile,
          authorization: () => readAuthorization(breg.authorizationFile),
        } } : {}),
      }]
    }))
    return {
      origin: actor.origin,
      port: actor.port,
      actor: actor.name,
      products,
      functionProductAliases,
    }
  })
}

export function previewPolicy(preview) {
  const page = preview.page === '/' ? '/index.html' : preview.page
  if (typeof page !== 'string' || !/^\/(?:[A-Za-z0-9][A-Za-z0-9_-]*\/)*[A-Za-z0-9][A-Za-z0-9_-]*\.html$/u.test(page)) {
    throw new Error('The preview needs a local HTML page.')
  }
  if (!Array.isArray(preview.functions) || preview.functions.some(name => !localId.test(name))
    || new Set(preview.functions).size !== preview.functions.length) {
    throw new Error('Expected distinct preview function IDs.')
  }
  const coordinatorFunctions = preview.coordinatorFunctions === undefined ? [] : preview.coordinatorFunctions
  if (!Array.isArray(coordinatorFunctions)
    || coordinatorFunctions.some(name => typeof name !== 'string' || !localId.test(name) || preview.functions.includes(name))
    || new Set(coordinatorFunctions).size !== coordinatorFunctions.length) {
    throw new Error('Expected distinct Coordinator-only function IDs outside the page selection.')
  }
  if (preview.functions.length + coordinatorFunctions.length > 64) {
    throw new Error('The preview exceeds the 64-function limit.')
  }
  if ((preview.actors === undefined) === (preview.breg === undefined)) {
    throw new Error('Expected either one actor with BReg routes or an actors map.')
  }
  const actors = new Map()
  if (preview.actors !== undefined) {
    const entries = typeof preview.actors === 'object' && preview.actors !== null ? Object.entries(preview.actors) : []
    if (entries.length < 1 || entries.length > 8 || entries.some(([name, routes]) => !localId.test(name)
      || typeof routes !== 'object' || routes === null
      || Object.keys(routes).some(kind => !['breg', 'casework', 'coordinator'].includes(kind)))) {
      throw new Error('Expected one to eight preview actors with breg, casework or coordinator routes.')
    }
    for (const [name, routes] of entries) {
      actors.set(name, Object.fromEntries(Object.entries(routes).map(([kind, set]) => [kind, compileRoutes(set)])))
    }
  }
  const allowsBreg = preview.breg === undefined ? () => false : compileRoutes(preview.breg)
  return {
    page,
    functions: new Set(preview.functions),
    coordinatorFunctions: new Set(coordinatorFunctions),
    actors,
    functionActors: functionActors(preview),
    allowsBreg,
  }
}

export async function collectStaticFiles(directory) {
  if (!(await lstat(directory)).isDirectory()) throw new Error('The preview output needs a directory.')
  const files = new Map()
  let size = 0
  async function walk(root, prefix) {
    for (const entry of await readdir(root, { withFileTypes: true })) {
      if (!segment.test(entry.name) || entry.isSymbolicLink()) continue
      const path = join(root, entry.name)
      const route = prefix + '/' + entry.name
      if (entry.isDirectory()) {
        await walk(path, route)
      } else if (entry.isFile() && contentTypes.has(extname(entry.name))) {
        const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
        try {
          const info = await file.stat()
          if (!info.isFile()) throw new Error('The preview output needs regular files.')
          if (info.size > maxStaticSize - size) throw new Error('The preview output exceeds 32 MiB.')
          const chunks = []
          let length = 0
          for (;;) {
            const chunk = Buffer.allocUnsafe(Math.min(64 * 1024, maxStaticSize - size + 1))
            const { bytesRead } = await file.read(chunk)
            if (bytesRead === 0) break
            size += bytesRead
            length += bytesRead
            if (size > maxStaticSize) throw new Error('The preview output exceeds 32 MiB.')
            chunks.push(chunk.subarray(0, bytesRead))
          }
          files.set(route, { data: Buffer.concat(chunks, length), type: contentTypes.get(extname(entry.name)) })
        } finally {
          await file.close()
        }
      }
    }
  }
  await walk(directory, '')
  return files
}

async function readRequestBody(request, limit, signal) {
  const chunks = []
  let length = 0
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    signal?.throwIfAborted()
    length += chunk.length
    if (length > limit) throw new RequestError(413, 'Payload too large')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

// An answer longer than the gateway reads, counted once decoded.
class AnswerTooLarge extends Error {}

async function readResponseBody(response) {
  let length = 0
  const chunks = []
  if (!response.body) return Buffer.alloc(0)
  for await (const chunk of response.body) {
    length += chunk.length
    if (length > maxResponseSize) throw new AnswerTooLarge('Preview upstream response exceeds its limit.')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

const responseSecurity = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }
const sourcePairSecurity = { ...responseSecurity, 'content-security-policy': "default-src 'none'; frame-ancestors 'none'" }

function sendError(response, status, message, headers = responseSecurity) {
  response.writeHead(status, { ...headers, connection: 'close', 'content-type': 'application/json' })
  response.end(JSON.stringify({ message }))
}

// The rules the session service applies when it sends a source-pair call, so a
// page behaves the same in the preview as behind that service.
const sourcePairBodySize = 256 * 1024
const sourcePairQueryValueSize = 512
const sourcePairQuerySize = 2048
// Headers the session service reads or copies as one value: a repeated one is refused.
const sourcePairSingleHeaders = ['cookie', 'origin', 'registry-client', 'sec-fetch-site', 'content-type', 'accept',
  'idempotency-key', 'if-match', 'accept-language', 'traceparent']
// Copied on every shape, after a syntax check; Idempotency-Key and If-Match only on the shapes that name them.
const sourcePairCopiedAlways = ['accept', 'accept-language', 'traceparent']
const sourcePairCopiedWhenNamed = ['idempotency-key', 'if-match']
const sourcePairCopiedValueSize = 256
// A W3C trace context in lower-case hex: version, trace id, parent id and flags.
const traceContext = /^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/u
// One to 256 bytes of visible ASCII and spaces.
const plainValue = /^[\x20-\x7e]{1,256}$/u
const sourcePairResponseHeaders = ['content-type', 'etag', 'retry-after', 'content-language', 'registry-posture']
const sourceHeaders = ['registry-source-authorization', 'registry-source-profile']
const lowerUuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u
const compiledShapes = sourcePairShapes.map(shape => ({ ...shape, parts: shape.path.slice(1).split('/'), names: new Set(shape.query) }))

// A failure of the preview's own Casework source-pair relay.
class SourcePairError extends RequestError {}

const sessionProblemType = 'https://id.registrystack.org/problems/registry-platform/session/'
// The session service's problem kind and title for each status a source-pair call fails with.
const sessionProblems = new Map([
  [400, ['refused', 'Forbidden']], [403, ['refused', 'Forbidden']],
  [413, ['refused', 'Forbidden']], [415, ['refused', 'Forbidden']],
  [503, ['unavailable', 'Session service unavailable']],
])

// A function problem the gateway answers itself, in the shape of the binding's
// own. The function ran, so whether its work took effect is unknown.
const functionProblemType = 'https://id.registrystack.org/problems/registry-platform/function/'
const functionTimeout = ['timeout', 'Function timed out', 'The function did not answer in time.']
const bodyTooLarge = ['body-too-large', 'Function body too large', 'The request body exceeds the function limit.']
const answerTooLarge = ['answer-too-large', 'Function answer too large', "The function's answer exceeds 4 MiB."]
const answerUndecodable = ['failed', 'Function failed', "The function's answer could not be decoded."]
const functionNotStarted = ['not-started', 'Function not started', 'The function did not start this call. Try again.']
const functionUpstreamFailed = ['upstream-failed', 'Function upstream failed', 'The function host could not complete the call.']
const sourcePairTimeout = ['timeout', 'Function timed out', 'The Casework request did not complete in time.']
const sourcePairUpstreamFailed = ['upstream-failed', 'Function upstream failed', 'The preview could not get a usable Casework answer.']

function sendFunctionProblem(response, status, callId, [suffix, title, detail], outcomeUnknown = true, headers = {}) {
  response.writeHead(status, { ...responseSecurity, connection: 'close', 'content-type': 'application/problem+json',
    [functionCallHeaders.id]: callId, ...headers })
  response.end(JSON.stringify({
    type: functionProblemType + suffix, title, status, code: 'function.' + suffix, detail, traceId: callId, outcomeUnknown,
  }))
}

// Node's fetch decodes gzip, deflate, br and zstd as it reads. A body that
// does not decode ends the read with the decoder's own error, which carries
// an errno and a code and names no system call, unlike a network failure.
function undecodable(error) {
  const cause = error?.cause
  return cause instanceof Error && typeof cause.errno === 'number' && typeof cause.code === 'string'
    && cause.syscall === undefined
}

function sendSessionProblem(response, status, [kind, title] = sessionProblems.get(status), headers = {}, detail) {
  response.writeHead(status, {
    ...sourcePairSecurity, ...headers, connection: 'close', 'content-type': 'application/problem+json', 'registry-session-answer': '1',
  })
  response.end(JSON.stringify({ type: sessionProblemType + kind, title, status, code: 'session.' + kind, ...(detail && { detail }) }))
}

/** `application/json`, with no parameter or only `charset=utf-8`, in any case, spaces around the parts allowed. */
function jsonContentType(value) {
  const [media, parameter, extra] = value.split(';').map(part => part.trim())
  return media.toLowerCase() === 'application/json' && extra === undefined
    && (parameter === undefined || parameter.toLowerCase() === 'charset=utf-8')
}

// The headers a source-pair call reads hold one value each, and its body is
// not encoded.
function sourcePairSingleValues(request) {
  if (sourcePairSingleHeaders.some(name => (request.headersDistinct[name]?.length ?? 0) > 1)) {
    throw new SourcePairError(400, 'A header is repeated')
  }
  if (request.headers['content-encoding'] !== undefined) throw new SourcePairError(400, 'The body must not be encoded')
}

// The page's headers the call passes on, each checked. Accept defaults to JSON.
function sourcePairCopiedHeaders(shape, headers) {
  const copied = []
  for (const name of [...sourcePairCopiedAlways, ...sourcePairCopiedWhenNamed.filter(name => shape.headers.includes(name))]) {
    const value = headers[name]
    if (value === undefined) continue
    const valid = name === 'traceparent' ? traceContext.test(value) : plainValue.test(value) && value.length <= sourcePairCopiedValueSize
    if (!valid) throw new SourcePairError(400, 'A header is malformed')
    copied.push([name, value])
  }
  if (headers.accept === undefined) copied.push(['accept', 'application/json'])
  return copied
}

// The body the headers announce fits the shape, before any byte is read.
function sourcePairBodyHeaders(shape, headers) {
  const declared = headers['content-length']
  if (declared !== undefined && !/^[0-9]+$/u.test(declared)) throw new SourcePairError(400, 'The body length is malformed')
  if (!shape.jsonBody) {
    if (headers['transfer-encoding'] !== undefined || Number(declared ?? 0) > 0) throw new SourcePairError(400, 'This route takes no body')
    return
  }
  if (!jsonContentType(headers['content-type'] ?? '')) throw new SourcePairError(415, 'The body must be JSON')
  if (declared !== undefined && Number(declared) > sourcePairBodySize) throw new SourcePairError(413, 'Payload too large')
}

// The call comes from the service's own page.
function sourcePairPageRules(headers, method, origin) {
  if (headers['registry-client'] !== 'page'
    || (headers['sec-fetch-site'] !== undefined && headers['sec-fetch-site'] !== 'same-origin')
    || (method !== 'GET' && headers.origin !== origin)) {
    throw new SourcePairError(403, 'Open the service page to make this request')
  }
}

// The source-pair shape a request matches by method and path, with the task or
// review request ID in lower-case hyphenated form only.
function sourcePairShape(method, path) {
  const parts = path.slice(1).split('/')
  return compiledShapes.find(shape => shape.method === method && shape.parts.length === parts.length
    && shape.parts.every((part, index) => part.startsWith('{') ? lowerUuid.test(parts[index]) : part === parts[index]))
}

const utf8 = new TextDecoder('utf-8', { fatal: true })

// A path segment percent-decoded: each `%XX` in either hex case becomes its
// byte, and a malformed `%` stays as written. Undefined when the bytes are
// not UTF-8.
function percentDecoded(part) {
  const bytes = []
  for (let index = 0; index < part.length; index += 1) {
    const pair = part.slice(index + 1, index + 3)
    if (part[index] === '%' && /^[0-9a-f]{2}$/iu.test(pair)) {
      bytes.push(Number.parseInt(pair, 16))
      index += 2
    } else {
      bytes.push(...Buffer.from(part[index]))
    }
  }
  try {
    return utf8.decode(Uint8Array.from(bytes))
  } catch {
    return undefined
  }
}

// The canonical spelling of a decoded path segment Casework would read as a
// UUID: hyphenated, 32 hex digits, or hyphenated within braces or after
// `urn:uuid:`, in any case. Anything else is not an identifier.
function canonicalUuid(text) {
  if (text.length === 38 && text.startsWith('{') && text.endsWith('}')) text = text.slice(1, -1)
  else if (text.length === 45 && text.slice(0, 9).toLowerCase() === 'urn:uuid:') text = text.slice(9)
  const hex = text.length === 32 ? text
    : text.length === 36 && [8, 13, 18, 23].every(index => text[index] === '-') ? text.replaceAll('-', '') : undefined
  if (hex === undefined || !/^[0-9a-f]{32}$/iu.test(hex)) return undefined
  const lower = hex.toLowerCase()
  return [lower.slice(0, 8), lower.slice(8, 12), lower.slice(12, 16), lower.slice(16, 20), lower.slice(20)].join('-')
}

// Only the shape's own query names, each once and not percent-encoded, with
// bounded values. An empty query is no query.
function sourcePairQuery(shape, query) {
  if (query === '') return ''
  if (query.length > sourcePairQuerySize) throw new SourcePairError(400, 'The query is too long')
  const seen = new Set()
  for (const member of query.split('&')) {
    const [name, ...value] = member.split('=')
    if (!shape.names.has(name) || seen.has(name) || value.join('=').length > sourcePairQueryValueSize) {
      throw new SourcePairError(400, 'The query is not one this route takes')
    }
    seen.add(name)
  }
  return '?' + query
}

// A W3C trace context the browser may receive from the peer: version 00 and
// neither the trace id nor the parent id all zeros.
const answerTraceContext = /^00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}$/u
const answerMediaTypes = ['application/json', 'application/problem+json']

// One request to the peer over plain HTTP, so every header value it answers
// with stays visible (fetch would join repeats and decode an encoding). No
// redirect is followed. The answer is read up to the response bound.
function sendToPeer(target, method, headers, body, signal) {
  return new Promise((resolve, reject) => {
    const outgoing = httpRequest(target, { method, headers, signal }, peer => {
      const chunks = []
      let length = 0
      peer.on('data', chunk => {
        length += chunk.length
        if (length > maxResponseSize) {
          peer.destroy()
          reject(new Error('Preview upstream response exceeds its limit.'))
          return
        }
        chunks.push(chunk)
      })
      peer.on('end', () => resolve({
        status: peer.statusCode, headers: peer.headersDistinct, values: peer.rawHeaders.filter((_, index) => index % 2),
        body: Buffer.concat(chunks, length),
      }))
      peer.on('error', reject)
    })
    outgoing.on('error', reject)
    outgoing.end(body)
  })
}

// Production's rule for a peer answer: one JSON or problem JSON content
// type, or none at all for an empty body.
function jsonOrEmpty(headers, body) {
  const types = headers['content-type'] ?? []
  if (types.length === 0) return body.length === 0
  return types.length === 1 && answerMediaTypes.includes(types[0].split(';')[0].trim().toLowerCase())
}

const echoes = (text, secrets) => secrets.some(secret => secret.length > 0 && text.includes(secret))

const jsonEscapes = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }

// `text` with its JSON string escapes decoded, without parsing it, so a token
// written as escapes in a JSON answer is still found. Read left to right, an
// escaped backslash is one character and starts no escape.
function decodedJsonEscapes(text) {
  return text.replace(/\\(u[0-9a-fA-F]{4}|["\\/bfnrt])/gu,
    (_, escape) => escape.length === 5 ? String.fromCharCode(Number.parseInt(escape.slice(1), 16)) : jsonEscapes[escape])
}

// The page's headers a function call passes on: all but credentials, the
// connection's own, the page's trace context, which the call's replaces, and
// the call headers, which only the gateway sets.
const unrelayedHeaders = new Set(['authorization', 'connection', 'content-length', 'cookie', 'expect', 'host', 'keep-alive',
  'proxy-authorization', 'proxy-connection', 'te', 'traceparent', 'trailer', 'transfer-encoding', 'upgrade',
  'x-registry-preview-function', 'x-registry-preview-origin', previewMachineHeader, ...sourceHeaders, ...coordinatorHeaders])
// A function's answer passes on its own headers and cookies, except the
// connection's own headers, the encoding the relay already undid, the session
// service's answer marker and the call headers, which only the gateway may
// send, and any cookie of the session service's, so a function cannot sign a
// browser in or out. Every answer gets nosniff.
const unpassedAnswerHeaders = new Set(['connection', 'content-encoding', 'content-length', 'keep-alive', 'proxy-connection',
  'registry-session-answer', 'set-cookie', 'te', 'trailer', 'transfer-encoding', 'upgrade'])
const sessionCookies = new Set(['__host-registry-session', 'registry-session', '__host-registry-signin', 'registry-signin'])
const cookieName = cookie => (cookie.includes('=') ? cookie.slice(0, cookie.indexOf('=')) : cookie).trim().toLowerCase()

function functionAnswerHeaders(headers, callId) {
  const result = { [functionCallHeaders.id]: callId }
  for (const [name, value] of headers) if (!unpassedAnswerHeaders.has(name) && !isCallHeader(name)) result[name] = value
  const cookies = headers.getSetCookie().filter(cookie => !sessionCookies.has(cookieName(cookie)))
  if (cookies.length) result['set-cookie'] = cookies
  result['x-content-type-options'] = 'nosniff'
  return result
}

function functionRequestHeaders(request, machineCall) {
  const headers = new Headers()
  const raw = request.rawHeaders
  const cookies = []
  for (let index = 0; index < raw.length; index += 2) {
    const name = raw[index].toLowerCase()
    const value = raw[index + 1]
    if (name === 'cookie') {
      if (machineCall) continue
      for (const pair of value.split(';')) {
        if (pair.trim() && !sessionCookies.has(cookieName(pair))) cookies.push(pair.trim())
      }
    } else if (!unrelayedHeaders.has(name) && !isCallHeader(name)) {
      headers.append(name, value)
    }
  }
  if (cookies.length) headers.set('cookie', cookies.join('; '))
  return headers
}

// The products one gateway reaches, keyed by service product ID. Each carries
// its loopback origin, the access profile the gateway pins (or null for a
// product that selects no profile by query), the routes the actor may use,
// and the actor's own credential for that product.
function gatewayProducts({ productId, profile, breg, authorization, preview, products }) {
  if (products !== undefined) {
    const entries = Object.entries(products)
    if (!entries.length || entries.some(([id, product]) => !localId.test(id)
      || typeof product.allows !== 'function' || typeof product.authorization !== 'function'
      || !(product.profile === null || typeof product.profile === 'string'))) {
      throw new Error('Expected preview products with routes, a profile and a credential.')
    }
    return new Map(entries.map(([id, product]) => [id, { ...product, origin: loopbackOrigin(product.origin) }]))
  }
  if (!localId.test(productId)) throw new Error('The preview needs a local product ID.')
  return new Map([[productId, {
    origin: loopbackOrigin(breg), profile, authorization, allows: compileRoutes(preview.breg),
  }]])
}

export async function startPreviewGateway({
  origin: initialOrigin,
  port,
  productId,
  profile,
  breg,
  products: declaredProducts,
  actor = null,
  application,
  authorization,
  publicDirectory,
  preview,
  functionKey,
  // The run's live call passes, shared with its internal listener.
  passes = createCallPasses(),
  // The product IDs each function declares, by function name.
  functionProducts = {},
  functionServiceProducts = {},
  serviceProducts = {},
  declarationDigest,
  machine,
  functionProductAliases = new Map(),
  // Each function's timeout in milliseconds, by function name.
  functionTimeouts,
  functionLimits = {},
  // The person behind this gateway as the run names them: a subject, an
  // issuer and the sign-in kind. A gateway that serves a page function needs one.
  person = null,
  sourcePairDeadlineMs = sourcePairDeadline,
  log = message => console.error(message),
}) {
  const timeoutFor = functionTimeoutFor(functionTimeouts)
  const verifyMachine = machine === undefined ? undefined : machineCaller(machine)
  // The actor this gateway signs in as: its own in an actors preview, or the
  // plan's one actor.
  const signedIn = actor ?? preview.actor ?? null
  const products = gatewayProducts({ productId, profile, breg, authorization, preview, products: declaredProducts })
  const policy = previewPolicy(preview)
  // A page caller waits at most 60 seconds. Longer calls are for machine callers, which reach the host directly.
  if ([...policy.functions].some(name => timeoutFor(name) > maxPageFunctionTimeoutSeconds * 1000)) {
    throw new Error("Expected each page function's timeout as whole milliseconds up to 60 seconds.")
  }
  const applicationOrigin = application === undefined && !policy.functions.size ? null : loopbackOrigin(application)
  // A page function runs for the person the gateway signs in as.
  if (applicationOrigin && policy.functions.size && person === null) {
    throw new Error('A page function acts for the person the preview signs in as. Name preview.actor in dev.yaml.')
  }
  const caller = applicationOrigin && policy.functions.size ? callerHeader(pageCaller(person)) : undefined
  const callerKey = caller === undefined ? undefined
    : createHash('sha256').update(JSON.stringify([person.issuer, person.subject])).digest('hex')
  const files = await collectStaticFiles(publicDirectory)
  if (!files.has(policy.page)) throw new Error('The preview output is missing the configured HTML page.')
  let origin = initialOrigin
  // The gateway owns the passes it mints, and holds a bounded number at once.
  const passOwner = Symbol('gateway')

  function fetchRelay(target, init, traceparent) {
    // Mark private function traffic as owned when the binding shares this process.
    const tracker = traceparent === undefined ? undefined : globalThis[Symbol.for('@registrystack/client/functions/dispatch')]
    return tracker === undefined ? fetch(target, init)
      : tracker.sendOwned(traceparent, () => tracker.capturedFetch(target, init))
  }

  async function relay(request, response, target, authorization, {
    bodyLimit = maxProductBodySize, timeoutMs = timeout, traceparent,
  } = {}) {
    const headers = new Headers({ authorization: await authorization() })
    for (const name of ['accept', 'content-type', 'if-match', 'if-none-match', 'idempotency-key']) {
      const value = request.headers[name]
      if (typeof value === 'string') headers.set(name, value)
    }
    if (traceparent !== undefined) headers.set('traceparent', traceparent)
    const upstream = await fetchRelay(target, {
      method: request.method,
      body: ['POST', 'PUT', 'PATCH'].includes(request.method) ? await readRequestBody(request, bodyLimit) : undefined,
      headers,
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    }, traceparent)
    const body = await readResponseBody(upstream)
    const result = { ...responseSecurity }
    for (const name of ['content-type', 'etag', 'retry-after']) {
      const value = upstream.headers.get(name)
      if (value !== null) result[name] = value
    }
    // One well-formed trace context, so the page can tell the product's own
    // empty answers apart. Repeated values arrive joined and fail the test.
    const trace = upstream.headers.get('traceparent')
    if (trace !== null && answerTraceContext.test(trace)) result.traceparent = trace
    response.writeHead(upstream.status, result).end(body)
  }

  // Sends one source-pair call as the session service does, with its checks in
  // the same order: the actor's Casework credential plus its BReg credential
  // and profile, the page's own query (the access profile included), and only
  // a JSON answer back.
  async function sendSourcePair(request, response, product, shape, path, rawQuery) {
    // One deadline covers the upload and the peer call. Expiry while
    // preparing the request means nothing was sent to Casework.
    const deadline = performance.now() + sourcePairDeadlineMs
    const signal = AbortSignal.timeout(sourcePairDeadlineMs)
    const inTime = () => {
      if (performance.now() >= deadline) throw new SourcePairError(408, 'The request did not arrive in time')
    }
    const beforeDispatch = async work => {
      const pending = Promise.resolve().then(work)
      pending.catch(() => {})
      const settled = new Promise((resolve, reject) => {
        const expired = () => reject(new SourcePairError(408, 'The request did not arrive in time'))
        if (signal.aborted) return expired()
        signal.addEventListener('abort', expired, { once: true })
        pending.then(resolve, reject).finally(() => signal.removeEventListener('abort', expired))
      })
      // The clock decides on either outcome: a wait that ends past the
      // deadline, in success or failure, is a request timeout.
      try {
        return await settled
      } finally {
        inTime()
      }
    }
    // Both credentials, read and checked. One the preview cannot read: 503,
    // as the session service answers when it holds no usable token.
    const credentials = () => beforeDispatch(() =>
      Promise.all([product.authorization(), product.sourcePair.authorization()]).catch(() => {
        throw new SourcePairError(503, 'The preview could not read a credential')
      }))
    const { headers } = request
    if (['authorization', ...sourceHeaders].some(name => headers[name] !== undefined)) {
      throw new SourcePairError(403, 'A page cannot send a credential')
    }
    sourcePairSingleValues(request)
    const copied = sourcePairCopiedHeaders(shape, headers)
    // The body follows the shape's jsonBody, not its method: a claim is a POST
    // with no body, and deleting a draft takes none either.
    sourcePairBodyHeaders(shape, headers)
    sourcePairPageRules(headers, shape.method, origin)
    const query = sourcePairQuery(shape, rawQuery)
    // The pair must be usable before any upload byte is read.
    await credentials()
    let body
    if (shape.jsonBody) {
      body = await beforeDispatch(async () => {
        const chunks = []
        let length = 0
        for await (const chunk of request.iterator({ destroyOnReturn: false })) {
          length += chunk.length
          if (length > sourcePairBodySize) throw new SourcePairError(413, 'Payload too large')
          chunks.push(chunk)
        }
        return Buffer.concat(chunks)
      })
    }
    // Read again just before sending, as a file may have changed during the upload.
    const [authorization, sourceAuthorization] = await credentials()
    const outgoing = new Headers({
      authorization,
      'registry-source-authorization': sourceAuthorization,
      'registry-source-profile': product.sourcePair.profile,
    })
    if (shape.jsonBody) outgoing.set('content-type', headers['content-type'])
    for (const [name, value] of copied) outgoing.set(name, value)
    inTime()
    let upstream
    try {
      upstream = await sendToPeer(product.origin + path + query, shape.method, Object.fromEntries(outgoing), body, signal)
    } catch {
      // Dispatch was attempted. The gateway cannot know whether it took effect.
      if (signal.aborted) throw new SourcePairError(504, 'Preview upstream timeout')
      throw new SourcePairError(502, 'Preview service unavailable')
    }
    const answer = upstream.body
    const secrets = [authorization, sourceAuthorization].map(value => value.replace(/^Bearer /u, ''))
    // A redirect, any encoding, a body that is not JSON (an empty body may
    // name no type) or a token anywhere makes the answer unusable.
    if ((upstream.status >= 300 && upstream.status < 400)
      || upstream.headers['content-encoding'] !== undefined
      || !jsonOrEmpty(upstream.headers, answer)
      || echoes(answer.toString('latin1'), secrets)
      || echoes(decodedJsonEscapes(answer.toString('latin1')), secrets)
      || upstream.values.some(value => echoes(value, secrets))) {
      throw new SourcePairError(502, 'Preview service unavailable')
    }
    const result = { ...sourcePairSecurity }
    for (const name of sourcePairResponseHeaders) {
      if (upstream.headers[name] !== undefined) result[name] = upstream.headers[name]
    }
    // The peer's trace context, when it sent exactly one well-formed value,
    // so the page can tell Casework's own empty answers apart.
    const traceparents = upstream.headers.traceparent ?? []
    if (traceparents.length === 1 && answerTraceContext.test(traceparents[0])) result.traceparent = traceparents[0]
    response.writeHead(upstream.status, result).end(answer)
  }

  // Relays one function call to the function host. The gateway mints a pass
  // for the call and sends it in place of any credential, with the call ID and
  // its trace context, the time left and the caller. The function's
  // clients bring the pass back on the internal listener for the products it
  // declares. The pass lives until its deadline or until the function host
  // releases it, so the gateway holds a bounded number and answers busy above
  // that, as the session service does.
  async function relayFunction(request, response, name, callId, below, query, machineCall, run) {
    const timeout = Math.min(timeoutFor(name), run?.timeout ?? Infinity)
    const deadline = performance.now() + timeout
    const signal = AbortSignal.timeout(timeout)
    const checkDeadline = () => {
      if (performance.now() >= deadline) throw new DOMException('The call deadline passed.', 'TimeoutError')
    }
    const replyRetryable = (status, problem, outcomeUnknown = true) => {
      sendFunctionProblem(response, machineCall ? 503 : status, callId, problem, outcomeUnknown,
        machineCall ? { 'retry-after': '1' } : {})
    }
    const limit = Object.hasOwn(functionLimits, name) ? functionLimits[name].bodyBytes : defaultFunctionBodyBytes
    let body
    let abortUpload
    try {
      if (!['GET', 'HEAD'].includes(request.method)) {
        const interrupted = new Promise((_, reject) => {
          abortUpload = () => reject(signal.reason)
          signal.addEventListener('abort', abortUpload, { once: true })
        })
        body = await Promise.race([readRequestBody(request, limit, signal), interrupted])
      }
      checkDeadline()
    } catch (error) {
      if (error?.name === 'TimeoutError') {
        replyRetryable(504, functionTimeout, false)
        return
      }
      if (!(error instanceof RequestError) || error.status !== 413) throw error
      sendFunctionProblem(response, 413, callId, bodyTooLarge, false)
      return
    } finally {
      if (abortUpload) signal.removeEventListener('abort', abortUpload)
    }
    const service = Object.hasOwn(functionServiceProducts, name) ? functionServiceProducts[name] : undefined
    const pass = passes.mint({
      owner: machineCall?.client ?? passOwner, functionName: name, callId, deadline, declarationDigest,
      person: machineCall ? undefined : callerKey,
      products: machineCall || !Object.hasOwn(functionProducts, name) ? [] : functionProducts[name],
      serviceProducts: service?.products,
      forward: (request, response, id, path, query, authority) =>
        forwardProductCall(name, callId, deadline, request, response, id, path, query, authority === 'service' ? service.role : undefined),
    })
    if (pass === undefined) {
      if (machineCall) sendSessionProblem(response, 429, ['rate-limited', 'Too many requests'], { 'retry-after': '1' })
      else sendSessionProblem(response, 503, ['busy', 'Busy'], { 'retry-after': '1' })
      return
    }
    const headers = functionRequestHeaders(request, machineCall)
    if (functionKey) headers.set('x-registry-preview-function', functionKey)
    headers.set('x-registry-preview-origin', origin)
    if (machineCall) headers.set(previewMachineHeader, '1')
    if (!machineCall) headers.set(previewCallerHeader, callerKey)
    headers.set(functionCallHeaders.pass, pass)
    headers.set(functionCallHeaders.id, callId)
    const traceparent = callTraceparent(callId)
    headers.set('traceparent', traceparent)
    headers.set(functionCallHeaders.timeout, String(Math.max(0, Math.floor(deadline - performance.now()))))
    headers.set(functionCallHeaders.caller, machineCall
      ? callerHeader({ kind: 'service', via: machineCall.kind, role: machineCall.role, clientId: machineCall.client })
      : caller)
    if (run) {
      headers.set('registry-call-run-id', run.id)
      headers.set('registry-call-run-step', run.step)
      headers.set('registry-call-run-attempt', run.attempt)
    }
    let upstream
    let answer
    try {
      upstream = await fetchRelay(applicationOrigin + '/functions/' + name + below + query, {
        method: request.method, body, headers, redirect: 'manual',
        signal,
      }, traceparent)
      answer = await readResponseBody(upstream)
      checkDeadline()
    } catch (error) {
      const late = error?.name === 'TimeoutError' || performance.now() >= deadline
      // An answer the function gave in time that the page cannot be given is
      // the function's failure: 500, with a function problem.
      let unanswerable
      if (!late && error instanceof AnswerTooLarge) unanswerable = ['its answer exceeds 4 MiB.', answerTooLarge]
      else if (!late && undecodable(error)) unanswerable = ['its answer could not be decoded.', answerUndecodable]
      if (unanswerable !== undefined) {
        log('Function ' + name + ' call ' + callId + ': ' + unanswerable[0])
        sendFunctionProblem(response, 500, callId, unanswerable[1])
        return
      }
      log('Function ' + name + ' call ' + callId + (late ? ' did not answer in time.' : ' could not complete.'))
      if (late) {
        replyRetryable(504, functionTimeout)
        return
      }
      if (error?.cause?.code === 'ECONNREFUSED') {
        passes.end(pass)
        sendFunctionProblem(response, 503, callId, functionNotStarted, false, { 'retry-after': '1' })
        return
      }
      replyRetryable(502, functionUpstreamFailed)
      return
    }
    if (upstream.headers.get(previewNotStartedHeader) === '1') passes.end(pass)
    response.writeHead(upstream.status, functionAnswerHeaders(upstream.headers, callId)).end(answer)
  }

  // Forwards one product call a function made with its pass, from the
  // internal listener, with this actor's own credential for that product and
  // the access profile the gateway pins. A pass covers a product's ordinary
  // calls only: on a paired Casework product, the review calls the session
  // service's sender sends with both of the reviewer's credentials, and every
  // other spelling of them, are refused. Each call carries the call's trace
  // context, in place of the function's. Refusals are marked, with no detail.
  async function forwardProductCall(name, callId, deadline, request, response, id, path, rawQuery, role) {
    const plain = status => sendSessionProblem(response, status)
    const refuse = () => {
      log('Function ' + name + ' call ' + callId + ': a call to ' + id + ' was refused.')
      plain(403)
    }
    const runtimeId = functionProductAliases.get(id) ?? id
    const roleProducts = role !== undefined && Object.hasOwn(serviceProducts, role) ? serviceProducts[role] : undefined
    const product = role === undefined ? products.get(runtimeId)
      : roleProducts && Object.hasOwn(roleProducts, id) ? roleProducts[id] : undefined
    // The pass listener already checked each product path segment.
    if (!product || path.length + rawQuery.length > 8192
      || (product.sourcePair && (sourcePairShape(request.method, path) !== undefined
        || sourcePairOtherDoor(request.method, '/registry/' + runtimeId + path)))) {
      refuse()
      return
    }
    try {
      const url = new URL(path + (rawQuery ? '?' + rawQuery : ''), 'http://127.0.0.1')
      if (product.profile !== null) {
        const requested = url.searchParams.getAll('accessProfile')
        if (requested.length > 1 || requested.some(value => value !== product.profile)) {
          refuse()
          return
        }
        if (product.kind !== 'scheduling' || schedulingProfilePaths.has(path)) {
          url.searchParams.set('accessProfile', product.profile)
        }
      }
      let credential = product.authorization
      if (role !== undefined) {
        try {
          const bearer = await product.authorization()
          credential = () => bearer
        } catch (error) {
          const cause = ['ENOENT', 'EACCES', 'EPERM', 'EIO'].includes(error?.code) ? error.code : 'invalid authorization file'
          log('Function ' + name + ' call ' + callId + ': could not read the credential for service role '
            + role + ' and audience ' + product.audience + ' (' + cause + ').')
          sendSessionProblem(response, 503, ['unavailable', 'Session service unavailable'])
          return
        }
      }
      await relay(request, response, product.origin + path + url.search, credential, {
        bodyLimit: defaultFunctionBodyBytes, timeoutMs: Math.max(1, Math.ceil(deadline - performance.now())),
        traceparent: callTraceparent(callId),
      })
    } catch (error) {
      if (error instanceof RequestError) {
        plain(error.status)
      } else {
        log('Function ' + name + ' call ' + callId + ': a call to ' + id + ' could not complete.')
        const timedOut = error?.name === 'TimeoutError'
        sendFunctionProblem(response, timedOut ? 504 : 502, callId, timedOut ? functionTimeout : functionUpstreamFailed)
      }
    }
  }

  // A shape's operation asked for at another door: HEAD on a read shape, or a
  // shape's path with an identifier spelled other than in lower-case
  // hyphenated form. Each operation has one address, so these are refused.
  function sourcePairOtherDoor(method, rawPath) {
    const [, prefix, id, ...rest] = rawPath.split('/')
    const product = prefix === 'registry' ? products.get(id) : undefined
    if (!product?.sourcePair || !rest.length) return false
    const asked = method === 'HEAD' ? 'GET' : method
    if (sourcePairShape(asked, '/' + rest.join('/')) !== undefined) return method === 'HEAD'
    // Casework percent-decodes every segment and reads an identifier in any
    // spelling its UUID parser accepts.
    const decoded = rest.map(percentDecoded)
    if (decoded.some(part => part === undefined)) return false
    return sourcePairShape(asked, '/' + decoded.map(part => canonicalUuid(part) ?? part).join('/')) !== undefined
  }

  // The declared source-pair call `method` and `rawPath` name, if any.
  function sourcePairCall(method, rawPath) {
    const [, prefix, id, ...rest] = rawPath.split('/')
    const product = prefix === 'registry' ? products.get(id) : undefined
    if (!product?.sourcePair || !rest.length) return undefined
    const path = '/' + rest.join('/')
    const shape = sourcePairShape(method, path)
    return shape && product.allows(method, path) ? { product, shape, path } : undefined
  }

  async function route(request, response) {
    const arrived = performance.now()
    const { method, url: rawTarget, headers } = request
    const [rawPath, ...search] = rawTarget.split('?')
    if (headers.host !== new URL(origin).host || request.headersDistinct.host?.length !== 1) {
      throw new RequestError(403, 'Use the local preview address')
    }
    // Only the gateway sets a call header, on a call it admits to a function,
    // so it removes every one a page sends, and a pass works only on the
    // internal listener.
    for (const name of Object.keys(headers)) if (isCallHeader(name)) delete headers[name]
    for (const name of Object.keys(request.headersDistinct)) if (isCallHeader(name)) delete request.headersDistinct[name]
    if (method === 'GET' && rawTarget === healthPath) {
      response.writeHead(204, responseSecurity).end()
      return
    }
    // The actor this origin serves, so one built page can show its controls.
    // It carries no credential and answers only the page.
    if (actor !== null && method === 'GET' && rawTarget === '/_rstack/actor') {
      if (headers['registry-client'] !== 'page' || (headers.origin !== undefined && headers.origin !== origin)
        || (headers['sec-fetch-site'] !== undefined && headers['sec-fetch-site'] !== 'same-origin')) {
        throw new RequestError(403, 'Open the service page to make this request')
      }
      response.writeHead(200, { ...responseSecurity, 'content-type': 'application/json' })
        .end(JSON.stringify({ actor }))
      return
    }
    if (sourcePairOtherDoor(method, rawPath)) throw new SourcePairError(403, 'Use the address the page client sends')
    if (!rawPath.startsWith('/') || rawTarget.length > 8192 || rawTarget.includes('#') ||
      (rawPath !== '/' && !rawPath.slice(1).split('/').every(part => segment.test(part)))) {
      throw new RequestError(404, 'Unknown preview route')
    }
    const url = new URL(rawPath + (search.length ? '?' + search.join('?') : ''), origin)
    if (rawPath === '/api/machine/functions' || rawPath.startsWith('/api/machine/functions/')) {
      const [, , , , name, ...below] = rawPath.split('/')
      if (!applicationOrigin || !(policy.functions.has(name) || policy.coordinatorFunctions.has(name))) {
        sendSessionProblem(response, 404, ['not-found', 'Not found'])
        return
      }
      const machineCall = verifyMachine?.(name, request.headersDistinct.authorization)
      const refuse = () => sendSessionProblem(response, 401, ['refused', 'Forbidden'], { 'www-authenticate': 'Bearer' })
      if (!machineCall) return refuse()
      const keys = request.headersDistinct['idempotency-key']
      if (method !== 'GET' && method !== 'HEAD' && (keys?.length !== 1 || !keys[0].trim())) {
        sendSessionProblem(response, 400, ['refused', 'Forbidden'], {}, 'Machine requests other than GET or HEAD require one idempotency-key header.')
        return
      }
      const callId = newCallId()
      response.setHeader(functionCallHeaders.id, callId)
      const run = machineCall.kind === 'coordinator' ? coordinatorRun(request.headersDistinct) : undefined
      if (machineCall.kind === 'coordinator') {
        const refuseRun = (status, reason, title) => {
          log('Function ' + name + ' call ' + callId + ': refused Coordinator caller ' + JSON.stringify(machineCall.client)
            + ' (session.' + reason + ').')
          sendSessionProblem(response, status, [reason, title])
        }
        if (run === undefined) {
          return refuseRun(400, 'coordinator-run-headers', 'Invalid Coordinator run headers')
        }
        run.timeout = Math.floor(Math.min(timeoutFor(name), run.timeout) - (performance.now() - arrived))
        if (run.timeout <= 0) {
          return refuseRun(504, 'coordinator-timeout', 'Coordinator call timed out')
        }
      }
      await relayFunction(request, response, name, callId, below.map(part => '/' + part).join(''), url.search, machineCall, run)
      return
    }

    const isApi = ['/api', '/registry', '/_rstack'].some(prefix => rawPath === prefix || rawPath.startsWith(prefix + '/'))
    if (!isApi && method === 'GET') {
      const file = files.get(rawPath === '/' ? policy.page : rawPath)
      if (file) {
        response.writeHead(200, {
          ...responseSecurity,
          'content-type': file.type,
          'content-security-policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        }).end(file.data)
        return
      }
      if (rawPath === '/favicon.ico') {
        response.writeHead(204, responseSecurity).end()
        return
      }
    }
    // A source-pair call meets the session service's own checks, in its order.
    const paired = sourcePairCall(method, rawPath)
    if (paired) {
      await sendSourcePair(request, response, paired.product, paired.shape, paired.path, search.join('?'))
      return
    }
    if (headers['registry-client'] !== 'page'
      || (headers.origin !== undefined && headers.origin !== origin)
      || (headers['sec-fetch-site'] !== undefined && headers['sec-fetch-site'] !== 'same-origin')
      || (method !== 'GET' && headers.origin !== origin)) {
      throw new RequestError(403, 'Open the service page to make this request')
    }
    // The gateway adds the source credential and profile itself.
    if (sourceHeaders.some(name => Object.hasOwn(headers, name))) {
      throw new RequestError(403, 'A page cannot send a source credential')
    }
    // A function takes any method, on its own path or below it, with a query.
    const [, api, functions, name, ...below] = rawPath.split('/')
    if (applicationOrigin && api === 'api' && functions === 'functions' && policy.functions.has(name)) {
      // Every answer to the call names it, its refusals and failures included,
      // as the session service names each function call it decides on, so a
      // page can report the call.
      const callId = newCallId()
      response.setHeader(functionCallHeaders.id, callId)
      // A function the plan names actors for admits only those, as the session
      // service admits only the page caller roles a function declares, and
      // refuses the others before it mints a pass.
      const admitted = policy.functionActors.get(name)
      if (admitted !== undefined && !admitted.has(signedIn)) {
        sendSessionProblem(response, 403)
        return
      }
      await relayFunction(request, response, name, callId, below.map(part => '/' + part).join(''), url.search)
      return
    }
    const [, prefix, id, ...rest] = rawPath.split('/')
    const product = prefix === 'registry' ? products.get(id) : undefined
    if (product && rest.length) {
      const productPath = '/' + rest.join('/')
      if (product.allows(method, productPath)) {
        if (product.profile === null) {
          // A product that selects no profile by query takes no query at all.
          if (url.search) throw new RequestError(404, 'Unknown preview route')
        } else {
          const requestedProfiles = url.searchParams.getAll('accessProfile')
          if (requestedProfiles.length > 1 || requestedProfiles.some(value => value !== product.profile)) {
            throw new RequestError(403, 'The request selects another access profile')
          }
          url.searchParams.set('accessProfile', product.profile)
        }
        await relay(request, response, product.origin + productPath + url.search, product.authorization)
        return
      }
    }
    throw new RequestError(404, 'Unknown preview route')
  }

  const server = createServer({
    requestTimeout: timeout,
    headersTimeout: timeout,
    connectionsCheckingInterval: 1000,
  }, (request, response) => {
    route(request, response).catch((error) => {
      if (error instanceof SourcePairError) {
        const { status } = error
        if (status === 408 || status === 504 || status === 502) {
          sendFunctionProblem(response, status === 502 ? 502 : 504, newCallId(),
            status === 502 ? sourcePairUpstreamFailed : sourcePairTimeout, status !== 408,
            { ...sourcePairSecurity, 'registry-session-answer': '1' })
        } else {
          sendSessionProblem(response, status)
        }
        return
      }
      if (!(error instanceof RequestError)) console.error('The preview could not complete a request.')
      sendError(response, error instanceof RequestError ? error.status : 502,
        error instanceof RequestError ? error.message : 'Preview service unavailable')
    })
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
      return new Promise((resolve, reject) => {
        server.close(error => error ? reject(error) : resolve())
        server.closeAllConnections()
      })
    },
  }
}
