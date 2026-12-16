import { staticContentType, staticPathSegment as segment } from './static-files.mjs'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { constants } from 'node:fs'
import { lstat, open, readdir } from 'node:fs/promises'
import http, { createServer } from 'node:http'
import { isIP } from 'node:net'
import { join } from 'node:path'
import {
  callTraceparent, callerHeader, createCallPasses, functionCallHeaders, functionDoorHeaders, functionTimeoutFor, isCallHeader, newCallId, pageCaller,
  plainSegment, publicCallerHeader, releasePath,
} from './call-pass.mjs'
import {
  defaultFunctionBodyBytes, functionActors, healthPath, localId, loopbackOrigin, maxFunctionTimeoutSeconds, maxPageFunctionTimeoutSeconds, readAuthorization,
} from './config.mjs'
import { createDevUiForwarder, devUiRequestPath, rejectUpgrade } from './dev-ui.mjs'
import { coordinatorHeaders, coordinatorRun, machineTokenVerifier } from './function-identity.mjs'
import { previewCallerHeader, previewGenerationHeader, previewMachineHeader, previewNotStartedHeader } from './host.mjs'
import { singleLogLine } from './log.mjs'

const maxResponseSize = 4 * 1024 * 1024
// A page's own product call.
const maxProductBodySize = 32_768
const maxStaticSize = 32 * 1024 * 1024
const timeout = 15_000
const functionTransportMarginMs = 5_000
const answerMarginMs = 2_000
// Scheduling rejects unknown query fields. Only these public operations
// select an access profile in the query.
const schedulingProfilePaths = new Set(['/v1/operational/appointments', '/v1/source-busy/apply', '/v1/source-busy/preview'])
const pageFunctionPrefix = '/api/functions'
const machineFunctionPrefix = '/api/machine/functions'
const webhookFunctionPrefix = '/api/webhooks/functions'
// Session's webhook check buffers the whole delivery, so no declared limit
// takes a webhook body above this.
const maxWebhookBodyBytes = 1024 * 1024
// The provider headers Session's check needs exactly once each.
const webhookCheckHeaders = ['webhook-id', 'webhook-timestamp', 'webhook-signature']
// The context Session's webhook check sets on the call it admits.
const webhookCallHeaders = ['registry-call-key', 'registry-call-webhook-event', 'registry-call-webhook-received-at']
export const isApiPath = path => ['/api', '/registry', '/_rstack'].some(prefix => path === prefix || path.startsWith(prefix + '/'))
const csrfMethods = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

function shouldPinAccessProfile(kind, path) {
  if (kind === 'scheduling') return schedulingProfilePaths.has(path)
  // BReg's parties list accepts only limit and cursor.
  return kind !== 'breg' || path !== '/v1/acting-for/parties'
}

function holdsPrefix(prefix, path) {
  return path === prefix || path.startsWith(prefix.endsWith('/') ? prefix : prefix + '/')
}

function holdsPage(page, path) {
  return page.match === 'exact' ? path === page.prefix : holdsPrefix(page.prefix, path)
}

function devUiRoute(target) {
  const rawPath = devUiRequestPath(target)
  if (rawPath === undefined || /%2f/iu.test(rawPath)) return undefined
  try {
    // Match route ownership after decoding. Refuse ambiguous separators,
    // path parameters, and dot segments before the frontend can interpret them differently.
    const path = decodeURIComponent(rawPath)
    if (/[;\\%?#\p{Cc}]/u.test(path) || path.includes('//')
      || path.split('/').some(part => part === '.' || part === '..')) return undefined
    return { path, target: path === rawPath ? target : encodeURI(path) + target.slice(rawPath.length) }
  } catch {
    return undefined
  }
}

// Envoy compares the original host and port without normalizing them. An
// absent or empty Origin falls back to Referer. An opaque Origin refuses.
function csrfSourceAuthority({ origin, referer }) {
  if (origin === 'null') return ''
  const source = origin || referer || ''
  const authority = /^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@\\\s]*@)?([^/?#@\\\s]+)(?:[/?#]\S*)?$/iu.exec(source)?.[1]
  return authority !== undefined && URL.canParse(source) ? authority : source
}

// Session permits a final slash and URL path segments, without path parameters or encoded NUL.
function cleanFunctionPath(path) {
  return path.slice(1).split('/').every((part, index, parts) => part === ''
    ? index === parts.length - 1
    : plainSegment(part) && !part.includes(';') && !part.includes('%00'))
}
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu
const revision = /^[1-9][0-9]{0,18}$/u
const maximumRevision = '9223372036854775807'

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
// a credential for.
export function actorGatewayOptions(artifact, actors) {
  const policy = previewPolicy(artifact.preview)
  const kinds = new Map((artifact.routeProducts ?? []).map(product => [product.id, product.kind]))
  kinds.set(artifact.product.id, 'breg')
  const functionProductAliases = new Map((artifact.routeProducts ?? [])
    .filter(product => product.functionReference !== undefined).map(product => [product.functionReference, product.id]))
  const none = compileRoutes({})
  return actors.map(actor => {
    const routes = policy.actors.get(actor.name)
    const products = Object.fromEntries(Object.entries(actor.products).map(([id, product]) => {
      const kind = kinds.get(id)
      return [id, {
        origin: product.baseUrl,
        kind,
        profile: product.profile,
        authorization: () => readAuthorization(product.authorizationFile),
        allows: kind !== undefined && (kind !== 'breg' || id === artifact.product.id) && Object.hasOwn(routes, kind) ? routes[kind] : none,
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

// A product reference can outlive the Session target set when only a machine
// function reaches that product. Session checks and forwards only its own
// configured targets, so aliases outside that set stay on the local path.
export function sessionProductAliases(routeProducts = [], products = {}) {
  const targets = new Set(Object.keys(products))
  return new Map(routeProducts
    .filter(product => product.functionReference !== undefined && targets.has(product.id))
    .map(product => [product.functionReference, product.id]))
}

export function browserProduct(products, id, primaryId) {
  const product = products.get(id)
  return product?.kind === 'breg' && id !== primaryId ? undefined : product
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
  const publicFunctions = preview.publicFunctions === undefined ? [] : preview.publicFunctions
  if (!Array.isArray(publicFunctions) || new Set(publicFunctions).size !== publicFunctions.length
    || publicFunctions.some(name => !preview.functions.includes(name))) {
    throw new Error('Expected distinct public IDs from the preview function list.')
  }
  const coordinatorFunctions = preview.coordinatorFunctions === undefined ? [] : preview.coordinatorFunctions
  if (!Array.isArray(coordinatorFunctions)
    || coordinatorFunctions.some(name => typeof name !== 'string' || !localId.test(name) || preview.functions.includes(name))
    || new Set(coordinatorFunctions).size !== coordinatorFunctions.length) {
    throw new Error('Expected distinct Coordinator-only function IDs outside the page selection.')
  }
  // Every function with a webhook caller, whatever its other callers. It
  // grants no page or machine caller, so a function counts once toward the limit.
  const webhookFunctions = preview.webhookFunctions === undefined ? [] : preview.webhookFunctions
  if (!Array.isArray(webhookFunctions)
    || webhookFunctions.some(name => typeof name !== 'string' || !localId.test(name))
    || new Set(webhookFunctions).size !== webhookFunctions.length) {
    throw new Error('Expected distinct webhook function IDs.')
  }
  if (new Set([...preview.functions, ...coordinatorFunctions, ...webhookFunctions]).size > 64) {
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
  if (preview.actors === undefined && typeof preview.actor === 'string' && localId.test(preview.actor)) {
    actors.set(preview.actor, { breg: allowsBreg })
  }
  return {
    page,
    functions: new Set(preview.functions),
    publicFunctions: new Set(publicFunctions),
    coordinatorFunctions: new Set(coordinatorFunctions),
    webhookFunctions: new Set(webhookFunctions),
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
      } else if (entry.isFile()) {
        const type = staticContentType(entry.name)
        if (type === undefined) continue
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
          files.set(route, { data: Buffer.concat(chunks, length), type })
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

// An answer longer than the gateway reads.
class AnswerTooLarge extends Error {}

function isConnectionRefused(error) {
  return error?.code === 'ECONNREFUSED'
    || error?.cause?.code === 'ECONNREFUSED'
    || (Array.isArray(error?.errors) && error.errors.length > 0 && error.errors.every(item => item?.code === 'ECONNREFUSED'))
}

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

const eventsPath = '/_rstack/events'
const reloadScriptPath = '/_rstack/reload.js'
const reloadScript = `(() => {
  const generation = Number(new URL(document.currentScript.src).searchParams.get('generation'));
  async function check() {
    try {
      const response = await fetch('/_rstack/events', { headers: { 'Registry-Client': 'page' } });
      if (response.ok && await response.json() !== generation) {
        location.reload();
        return;
      }
    } catch {
      // Retry if the local gateway was temporarily unavailable.
    }
    setTimeout(check, 500);
  }
  setTimeout(check, 500);
})();`

const responseSecurity = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }
const sessionProblemSecurity = { ...responseSecurity, 'content-security-policy': "default-src 'none'; frame-ancestors 'none'" }

function sendError(response, status, message, headers = responseSecurity) {
  response.writeHead(status, { ...headers, connection: 'close', 'content-type': 'application/json' })
  response.end(JSON.stringify({ message }))
}

async function sendFetchResponse(response, answer, publicCall = false) {
  const headers = publicCall ? publicAnswerHeaders(answer.headers) : Object.fromEntries(answer.headers)
  if (!publicCall) {
    const cookies = answer.headers.getSetCookie()
    if (cookies.length) headers['set-cookie'] = cookies
  }
  const body = answer.body === null ? undefined : Buffer.from(await answer.arrayBuffer())
  response.writeHead(answer.status, headers).end(body)
}

const sourceHeaders = ['registry-source-authorization', 'registry-source-profile']
const callContextHeaders = ['registry-acting-for', 'registry-acting-for-actor', 'txn-token']
const hasCallContextHeader = headers => callContextHeaders.some(name => Object.hasOwn(headers, name))
const sessionCallContextHeaders = ['txn-token', 'registry-acting-for']

function sessionCallContext(headers) {
  if (!(headers instanceof Headers)) return []
  const context = []
  for (const name of sessionCallContextHeaders) {
    const value = headers.get(name)
    if (value !== null && value.length > 0) context.push([name, value])
  }
  return context
}
const sessionProblemType = 'https://id.registrystack.org/problems/registry-platform/session/'
const functionOutcomeHeader = 'registry-function-outcome'
// The common Session problem for each status.
const sessionProblems = new Map([
  [400, ['refused', 'Forbidden']], [403, ['refused', 'Forbidden']],
  [503, ['unavailable', 'Session service unavailable']],
])

// A function problem the gateway answers itself, in the shape of the binding's
// own. The function ran, so whether its work took effect is unknown.
const functionProblemType = 'https://id.registrystack.org/problems/registry-platform/function/'
const functionTimeout = ['timeout', 'Function timed out', 'The function did not answer in time.']
const bodyTooLarge = ['body-too-large', 'Function body too large', 'The request body exceeds the function limit.']
const functionNotStarted = ['not-started', 'Function not started', 'The function did not start this call. Try again.']
const functionUpstreamFailed = ['upstream-failed', 'Function upstream failed', 'The function host could not complete the call.']
function sendFunctionProblem(response, status, callId, [suffix, title, detail], outcomeUnknown = true, headers = {}) {
  response.writeHead(status, { ...responseSecurity, connection: 'close', 'content-type': 'application/problem+json',
    ...headers, ...(callId !== undefined && { [functionCallHeaders.id]: callId,
      ...(outcomeUnknown && { [functionOutcomeHeader]: 'unknown' }) }) })
  response.end(JSON.stringify({
    type: functionProblemType + suffix, title, status, code: 'function.' + suffix, detail, traceId: callId, outcomeUnknown,
  }))
}

function sendSessionProblem(response, status, [kind, title] = sessionProblems.get(status), headers = {}, detail) {
  const head = response.req.method === 'HEAD'
  response.writeHead(status, {
    ...sessionProblemSecurity, ...headers, connection: 'close', 'registry-session-answer': '1',
    ...(!head && { 'content-type': 'application/problem+json' }),
  })
  response.end(head ? undefined
    : JSON.stringify({ type: sessionProblemType + kind, title, status, code: 'session.' + kind, ...(detail && { detail }) }))
}

// A W3C trace context the browser may receive from the peer: version 00 and
// neither the trace id nor the parent id all zeros.
const answerTraceContext = /^00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}$/u
const checkedPass = /^rsp1_[a-z2-7]{8}_[A-Za-z0-9_-]{43}$/u
const checkedCaller = /^[A-Za-z0-9_-]{1,16384}$/u
const callerVia = /^[a-z0-9-]{1,64}$/u
const callerFact = value => typeof value === 'string' && value.length >= 1 && value.length <= 1024
  && !/[\u0000-\u001f\u007f-\u009f]/u.test(value)
const plainObject = value => typeof value === 'object' && value !== null && !Array.isArray(value)
const exactObject = (value, keys) => plainObject(value) && Object.keys(value).length === keys.length
  && keys.every(key => Object.hasOwn(value, key))
const personCallerKey = person => createHash('sha256').update(JSON.stringify([person.issuer, person.subject])).digest('hex')
function checkedPersonCaller(value) {
  if (!checkedCaller.test(value ?? '')) return undefined
  try {
    const caller = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
    if (!exactObject(caller, ['kind', 'via', 'person']) || caller.kind !== 'person' || !callerVia.test(caller.via)) return undefined
    const { person } = caller
    if (!exactObject(person, ['subject', 'issuer', 'signInKind', 'claims'])
      || !callerFact(person.subject) || !callerFact(person.issuer) || !callerFact(person.signInKind)
      || !plainObject(person.claims)) return undefined
    return caller
  } catch {
    return undefined
  }
}
// The service caller Session's webhook check names for a verified delivery.
function checkedWebhookCaller(value) {
  if (!checkedCaller.test(value ?? '')) return false
  try {
    const caller = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
    return exactObject(caller, ['kind', 'via', 'role', 'clientId']) && caller.kind === 'service' && caller.via === 'webhook'
  } catch {
    return false
  }
}
// A webhook call has no page caller, so it keeps the function cap of 900 seconds.
function validSessionCall(headers, publicCall, webhookCall = false) {
  if (!(headers instanceof Headers)) return false
  const timeout = Number(headers.get(functionCallHeaders.timeout))
  const maximum = webhookCall ? maxFunctionTimeoutSeconds : maxPageFunctionTimeoutSeconds
  return checkedPass.test(headers.get(functionCallHeaders.pass) ?? '')
    && /^[0-9a-f]{32}$/u.test(headers.get(functionCallHeaders.id) ?? '')
    && Number.isSafeInteger(timeout) && timeout >= 1 && timeout <= maximum * 1000
    && (webhookCall ? checkedWebhookCaller(headers.get(functionCallHeaders.caller))
      : publicCall ? headers.get(functionCallHeaders.caller) === publicCallerHeader
        : checkedPersonCaller(headers.get(functionCallHeaders.caller)) !== undefined)
    && answerTraceContext.test(headers.get('traceparent') ?? '')
}
const isReservedFunctionRequestHeader = name => isCallHeader(name) || name === functionOutcomeHeader
// The page's headers a function call passes on: all but credentials, the
// connection's own, the page's trace context, which the call's replaces, and
// the call and outcome headers, which the platform owns.
const unrelayedHeaders = new Set(['authorization', 'connection', 'content-length', 'cookie', 'expect', 'host', 'keep-alive',
  'proxy-authorization', 'proxy-connection', 'te', 'traceparent', 'trailer', 'transfer-encoding', 'upgrade',
  'x-registry-preview-function', 'x-registry-preview-origin', previewCallerHeader, previewGenerationHeader, previewMachineHeader,
  ...sourceHeaders, ...coordinatorHeaders, ...callContextHeaders])
// The statuses whose answer has no body.
const emptyStatuses = new Set([204, 205, 304])
// The seven hop-by-hop headers stripped from a function's answer before the gateway frames it.
const answerHopByHop = ['connection', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']
// A function's answer passes on its own headers and cookies, including
// Content-Encoding and Content-Length, except the seven hop-by-hop headers,
// the session service's answer marker and the call headers, which only the
// gateway may send, and any cookie of the session service's, so a function
// cannot sign a browser in or out. The binding's outcome header travels with
// the answer. Every answer gets nosniff.
const unpassedFunctionAnswerHeaders = new Set([...answerHopByHop,
  'registry-session-answer', 'registry-function-product-refused', 'set-cookie'])
// Session answers read through fetch have already been decoded by fetch.
const unpassedAnswerHeaders = new Set([...unpassedFunctionAnswerHeaders, 'content-encoding', 'content-length'])
const visitorHeaders = new Set(['authorization', 'cookie', 'forwarded', 'referer', 'user-agent', 'traceparent', 'tracestate', 'baggage',
  'x-request-id', 'x-forwarded-for', 'x-real-ip', 'b3', 'grpc-trace-bin'])
const isVisitorHeader = name => visitorHeaders.has(name) || name.startsWith('x-b3-') || name.startsWith('x-envoy-')
const sessionCookies = new Set(['__host-registry-session', 'registry-session', '__host-registry-signin', 'registry-signin'])
const namespacedSessionCookie = /^(?:__host-)?registry-(?:session|signin)-[0-9a-f]{32}$/u
const browserIssuerCookie = /^(?:__secure-)?rstack_dev_session_[0-9a-f]{32}$/u
const cookieName = cookie => (cookie.includes('=') ? cookie.slice(0, cookie.indexOf('=')) : cookie).trim().toLowerCase()
const privateBrowserCookie = cookie => {
  const name = cookieName(cookie)
  return sessionCookies.has(name) || namespacedSessionCookie.test(name) || browserIssuerCookie.test(name)
}

function trimCookieWsp(value) {
  return value.replace(/^[ \t]+|[ \t]+$/g, '')
}

// Validate a Set-Cookie value from the issuer before relaying it to the browser.
// When publicOrigin is set (HTTPS): require Path=/_rstack/issuer, Secure, HttpOnly, and no Domain.
// When publicOrigin is not set (loopback only): prefix check only (the issuer is trusted on loopback).
export function validIssuerSetCookie(value, issuerCookiePrefix, isPublic) {
  if (!value.startsWith(issuerCookiePrefix)) return false
  if (!isPublic) return true
  if (/[^\t\x20-\x7e]/.test(value)) return false
  const parts = value.split(';')
  let hasPath = false, hasSecure = false, hasHttpOnly = false
  for (let i = 1; i < parts.length; i++) {
    const raw = parts[i]
    const eqIndex = raw.indexOf('=')
    const attrName = trimCookieWsp(eqIndex === -1 ? raw : raw.slice(0, eqIndex)).toLowerCase()
    const attrValue = eqIndex === -1 ? '' : trimCookieWsp(raw.slice(eqIndex + 1))
    if (attrName === 'domain') return false
    if (attrName === 'path') {
      if (hasPath || attrValue !== '/_rstack/issuer') return false
      hasPath = true
    } else if (attrName === 'secure') {
      if (eqIndex !== -1) return false
      hasSecure = true
    } else if (attrName === 'httponly') {
      if (eqIndex !== -1) return false
      hasHttpOnly = true
    }
  }
  return hasPath && hasSecure && hasHttpOnly
}

export function isLoopbackHost(host) {
  if (typeof host !== 'string' || !host || /[\s/?#@]/.test(host)) return false
  const parsed = URL.parse('http://' + host)
  if (!parsed || parsed.pathname !== '/' || parsed.username || parsed.password || parsed.search || parsed.hash) return false
  const hostname = parsed.hostname
  if (hostname === '[::1]' || hostname === 'localhost' || hostname === 'localhost.') return true
  return isIP(hostname) === 4 && hostname.startsWith('127.')
}

export function hasBrowserSignals(headers) {
  return headers.origin !== undefined
    || Object.keys(headers).some(h => h.startsWith('sec-fetch-'))
    || headers.cookie !== undefined
}

function functionAnswerHeaders(headers, callId) {
  const result = { [functionCallHeaders.id]: callId }
  for (const [name, value] of Object.entries(headers)) {
    if (value !== undefined && !unpassedFunctionAnswerHeaders.has(name) && !isCallHeader(name)) result[name] = value
  }
  const rawCookies = headers['set-cookie']
  const cookies = (Array.isArray(rawCookies) ? rawCookies : typeof rawCookies === 'string' ? [rawCookies] : [])
    .filter(cookie => !privateBrowserCookie(cookie))
  if (cookies.length) result['set-cookie'] = cookies
  result['x-content-type-options'] = 'nosniff'
  return result
}

function publicFunctionAnswerHeaders(headers) {
  const result = { ...responseSecurity }
  for (const [name, value] of Object.entries(headers)) {
    if (value !== undefined && !unpassedFunctionAnswerHeaders.has(name) && !isVisitorHeader(name)
      && !name.startsWith('registry-') && name !== 'cache-control' && name !== 'x-content-type-options') {
      result[name] = value
    }
  }
  return result
}

async function relayFunctionAnswer(upstream, response, headers, signal, checkDeadline, restartIdle) {
  const status = upstream.statusCode
  const empty = emptyStatuses.has(status) || response.req.method === 'HEAD'
  if (empty) {
    delete headers['content-length']
    if (status === 205) headers['content-length'] = '0'
  }
  // Keep the gateway's problem response available until the first byte.
  for await (const chunk of upstream) {
    if (empty) break
    checkDeadline()
    // A slow caller waiting for drain counts against the same idle limit.
    if (status < 400) restartIdle?.()
    if (!response.headersSent) response.writeHead(status, headers)
    if (!response.write(chunk)) await once(response, 'drain', { signal })
  }
  checkDeadline()
  if (!response.headersSent) response.writeHead(status, headers)
  response.end()
}

function publicAnswerHeaders(headers) {
  const result = { ...responseSecurity }
  for (const [name, value] of headers) {
    if (!unpassedAnswerHeaders.has(name) && !isVisitorHeader(name) && !name.startsWith('registry-') && name !== 'cache-control') {
      result[name] = value
    }
  }
  return result
}

function functionRequestHeaders(request, machineCall, publicCall) {
  const headers = new Headers()
  const raw = request.rawHeaders
  const cookies = []
  for (let index = 0; index < raw.length; index += 2) {
    const name = raw[index].toLowerCase()
    const value = raw[index + 1]
    if (publicCall && isVisitorHeader(name)) continue
    if (name === 'cookie') {
      if (machineCall) continue
      for (const pair of value.split(';')) {
        if (pair.trim() && !privateBrowserCookie(pair)) cookies.push(pair.trim())
      }
    } else if (!unrelayedHeaders.has(name) && !isReservedFunctionRequestHeader(name)) {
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
function gatewayProducts({ productId, profile, breg, authorization, preview, products, sessionProducts }) {
  if (sessionProducts !== undefined) {
    const entries = Object.entries(sessionProducts)
    if (!entries.length || entries.some(([id, product]) => !localId.test(id) || !localId.test(product.kind))) {
      throw new Error('Expected checked Session products by runtime ID.')
    }
    return new Map(entries.map(([id, product]) => [id, {
      origin: loopbackOrigin(product.origin), kind: product.kind, profile: null, allows: () => false,
    }]))
  }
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
    origin: loopbackOrigin(breg), kind: 'breg', profile, authorization, allows: compileRoutes(preview.breg),
  }]])
}

// Session decides the pass and supplies the product access token. The gateway
// confines the destination and pins the configured profile from the checked
// bearer for the requested authority.
export function createSessionPassForwarder({ session, productId, breg, products, aliases = new Map(), serviceProducts = {} }) {
  const serviceEntries = Object.entries(serviceProducts)
  if (typeof session?.passCheck !== 'function' || typeof session?.accessActor !== 'function'
    || (serviceEntries.length > 0 && typeof session?.accessService !== 'function')) {
    throw new Error('Expected a checked Session pass client.')
  }
  const configured = products ?? { [productId]: { origin: breg, kind: 'breg' } }
  const productEntries = Object.entries(configured)
  if (!productEntries.length || productEntries.some(([id, product]) => !localId.test(id) || !localId.test(product.kind))) {
    throw new Error('Expected checked Session products by runtime ID.')
  }
  const targets = new Map(productEntries.map(([id, product]) => [id, { ...product, origin: loopbackOrigin(product.origin) }]))
  const serviceTargets = new Map(serviceEntries.map(([reference, product]) =>
    [reference, { kind: product.kind, origin: loopbackOrigin(product.origin) }]))
  if (!(aliases instanceof Map) || [...aliases].some(([reference, id]) => !localId.test(reference) || !targets.has(id))) {
    throw new Error('Expected checked Session function product references by runtime ID.')
  }
  return async (request, response) => {
    const decision = await session.passCheck({ method: request.method, target: request.url, headers: new Headers(request.headers) })
    if (decision.kind === 'answer') {
      await sendFetchResponse(response, decision.response)
      return
    }
    const remaining = Number(decision.headers.get(functionCallHeaders.timeout))
    const callId = decision.headers.get(functionCallHeaders.id)
    if (!Number.isSafeInteger(remaining) || remaining < 1 || remaining > maxFunctionTimeoutSeconds * 1000
      || !/^[0-9a-f]{32}$/u.test(callId ?? '')) {
      sendSessionProblem(response, 503, ['unavailable', 'Session service unavailable'])
      return
    }
    const [rawPath, ...query] = request.url.split('?')
    const [root, prefix, id, ...parts] = rawPath.split('/')
    const runtimeId = aliases.get(id) ?? id
    const authority = request.headersDistinct[functionDoorHeaders.authority]
    const service = authority?.length === 1 && authority[0] === 'service'
    const caller = authority?.length === 1 && authority[0] === 'caller'
    const product = root === '' && prefix === 'products'
      ? service ? serviceTargets.get(id) : caller ? targets.get(runtimeId) : undefined
      : undefined
    const path = product && parts.length && parts.every(plainSegment) ? '/' + parts.join('/') : undefined
    const selected = service ? session.accessService?.(decision.headers, id)
      : session.accessActor(decision.headers, products === undefined ? undefined : runtimeId)
    if (path === undefined || selected === undefined) {
      sendSessionProblem(response, 403, ['refused', 'Forbidden'])
      return
    }
    // Keep the destination authority entirely in the checked product configuration.
    const url = new URL(product.origin)
    url.pathname = path
    url.search = query.join('?')
    const requested = url.searchParams.getAll('accessProfile')
    if (requested.length > 1
      || ((service || selected.profile !== null) && requested.some(profile => profile !== selected.profile))) {
      sendSessionProblem(response, 403, ['refused', 'Forbidden'])
      return
    }
    if (selected.profile !== null && shouldPinAccessProfile(product.kind, path)) {
      url.searchParams.set('accessProfile', selected.profile)
    }
    const headers = new Headers()
    const length = decision.headers.get('content-length')
    const carriesBody = !['GET', 'HEAD'].includes(request.method)
      && ((length !== null && length !== '0') || decision.headers.has('transfer-encoding'))
    for (const name of ['accept', 'authorization', 'content-type', ...(carriesBody && length !== null ? ['content-length'] : []),
      'idempotency-key', 'if-match', 'if-none-match', 'traceparent']) {
      const value = decision.headers.get(name)
      if (value !== null) headers.set(name, value)
    }
    for (const [name, value] of sessionCallContext(decision.headers)) headers.set(name, value)
    const body = carriesBody ? request.iterator({ destroyOnReturn: false }) : undefined
    let upstream
    let answer
    try {
      upstream = await fetch(url, {
        method: request.method, headers, body, duplex: 'half', redirect: 'error', signal: AbortSignal.timeout(remaining),
      })
      answer = await readResponseBody(upstream)
    } catch (error) {
      if (error?.name !== 'TimeoutError') throw error
      sendFunctionProblem(response, 504, callId, functionTimeout)
      return
    }
    const result = { ...responseSecurity }
    for (const name of ['content-type', 'etag', 'retry-after', 'traceparent']) {
      const value = upstream.headers.get(name)
      if (value !== null) result[name] = value
    }
    response.writeHead(upstream.status, result).end(answer)
  }
}

export async function startPreviewGateway({
  origin: initialOrigin,
  publicOrigin,
  issuerUpstream,
  runId,
  port,
  productId,
  profile,
  breg,
  products: declaredProducts,
  sessionProducts,
  sessionRoutes,
  sessionPages = [],
  privateSourceRelay = false,
  actor = null,
  application,
  authorization,
  publicDirectory,
  devUiUrl,
  preview,
  functionKey,
  generations,
  reloadPage = false,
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
  // Registry Session's bounded local check and public-route client. When
  // present, it owns browser authentication and actor selection.
  session,
  log: writeLog = message => console.error(message),
}) {
  const log = message => writeLog(singleLogLine(message))
  const initialTimeoutFor = functionTimeoutFor(functionTimeouts)
  // A reload can add a long stream even to a gateway serving only pages.
  let longestBudget = generations ? maxFunctionTimeoutSeconds * 1000 : 0
  for (const budget of Object.values(functionTimeouts ?? {})) longestBudget = Math.max(longestBudget, budget)
  for (const { stream } of Object.values(functionLimits)) {
    if (stream) longestBudget = Math.max(longestBudget, stream.maximumSeconds * 1000)
  }
  const transportTimeout = Math.max(timeout, longestBudget + functionTransportMarginMs)
  const verifyMachineToken = machine === undefined ? undefined : machineTokenVerifier(machine)
  // The actor this gateway signs in as: its own in an actors preview, or the
  // plan's one actor.
  const signedIn = actor ?? preview.actor ?? null
  const products = gatewayProducts({ productId, profile, breg, authorization, preview, products: declaredProducts, sessionProducts })
  const moduleRoutes = sessionRoutes?.slice().sort((first, second) => second.prefix.length - first.prefix.length)
  const pages = sessionPages.map(page => typeof page === 'string'
    ? { prefix: page, match: 'prefix', signIn: null, public: false }
    : page)
  const hasPublicPage = pages.some(page => page.public)
  const signedProbePrefixes = (() => {
    const ordered = [
      ...pages.filter(page => !page.public && page.prefix === '/'),
      ...pages.filter(page => !page.public && page.prefix !== '/'),
    ]
    const seenKinds = new Set()
    const seenPrefixes = new Set()
    const prefixes = []
    for (const page of ordered) {
      if (page.signIn !== null) {
        if (seenKinds.has(page.signIn)) continue
        seenKinds.add(page.signIn)
      } else {
        if (seenPrefixes.has(page.prefix)) continue
        seenPrefixes.add(page.prefix)
      }
      prefixes.push(page.prefix)
    }
    return prefixes
  })()
  const scopedSessionPage = path => pages.some(page => page.prefix !== '/' && holdsPage(page, path))
  const privateDevUiPath = path => (session !== undefined && (holdsPrefix('/session', path) || holdsPrefix(releasePath, path)))
    || (privateSourceRelay && holdsPrefix('/source/v1', path))
  function moduleRoute(path) {
    const module = moduleRoutes?.find(route => holdsPrefix(route.prefix, path))
    if (module === undefined || pages.some(page => page.prefix.length > module.prefix.length && holdsPage(page, path))) {
      return undefined
    }
    return module
  }
  async function checkLiveDevRoute(request, path, options) {
    if (pages.length === 0 || pages.some(page => holdsPage(page, path))) {
      return await session.check(request, options)
    }
    if (hasPublicPage) {
      return { kind: 'allow', headers: new Headers() }
    }
    let firstAnswer
    for (const prefix of signedProbePrefixes) {
      const decision = typeof session.checkAs === 'function'
        ? await session.checkAs(prefix, request, options)
        : await session.check({ ...request, target: prefix }, options)
      if (decision.kind === 'allow' || decision.kind === 'expired') return decision
      firstAnswer ??= decision
      if (decision.kind === 'answer' && decision.response.status >= 500) return decision
    }
    return firstAnswer ?? { kind: 'answer', response: new Response(null, { status: 403 }) }
  }
  const policy = previewPolicy(preview)
  if (session === undefined && policy.publicFunctions.size) {
    throw new Error('Public preview functions require Registry Session.')
  }
  // A page caller waits at most 60 seconds for the first byte. Machine callers can wait longer.
  if ([...policy.functions].some(name => initialTimeoutFor(name) > maxPageFunctionTimeoutSeconds * 1000)) {
    throw new Error("Expected each page function's timeout as whole milliseconds up to 60 seconds.")
  }
  const applicationOrigin = application === undefined && !policy.functions.size ? null : loopbackOrigin(application)
  // A page function runs for the person the gateway signs in as.
  if (session === undefined && applicationOrigin && policy.functions.size && person === null) {
    throw new Error('A page function acts for the person the preview signs in as. Name preview.actor in dev.yaml.')
  }
  const caller = session === undefined && applicationOrigin && person !== null ? callerHeader(pageCaller(person)) : undefined
  const callerKey = caller === undefined ? undefined : personCallerKey(person)
  const devUi = devUiUrl === undefined ? undefined : createDevUiForwarder(devUiUrl, timeout)
  const initialFiles = devUi || generations?.current()?.staticFiles ? undefined : await collectStaticFiles(publicDirectory)
  if (initialFiles && !initialFiles.has(policy.page)) throw new Error('The preview output is missing the configured HTML page.')
  let origin = initialOrigin
  const browserOrigin = () => publicOrigin ?? origin
  const publicHost = publicOrigin === undefined ? undefined : new URL(publicOrigin).host
  const issuer = issuerUpstream === undefined ? undefined : loopbackOrigin(issuerUpstream)
  const issuerPrefix = '/_rstack/issuer'
  const issuerCookie = (publicOrigin !== undefined ? '__Secure-' : '') + 'rstack_dev_session_' + runId + '='
  // The gateway owns the passes it mints, and holds a bounded number at once.
  const passOwner = Symbol('gateway')

  function sendFunctionHttp(target, { method, headers, body, signal }) {
    const wireHeaders = Object.fromEntries(headers)
    if (body !== undefined) wireHeaders['content-length'] = String(body.byteLength)
    return new Promise((resolve, reject) => {
      const outbound = http.request(target, { method, headers: wireHeaders, agent: false, signal }, resolve)
      outbound.on('error', reject)
      outbound.end(body)
    })
  }

  function functionRelay(target, init, traceparent) {
    // A gateway relay is host traffic even while another handler is active.
    const tracker = globalThis[Symbol.for('@registrystack/client/functions/dispatch')]
    if (tracker === undefined) return sendFunctionHttp(target, init)
    return tracker.sendOwned(traceparent, () => sendFunctionHttp(target, init))
  }

  function fetchRelay(target, init, traceparent) {
    // A gateway relay is host traffic even while another handler is active.
    const tracker = globalThis[Symbol.for('@registrystack/client/functions/dispatch')]
    if (tracker === undefined) return fetch(target, init)
    if (traceparent === undefined) {
      traceparent = callTraceparent(newCallId())
      init.headers.set('traceparent', traceparent)
    }
    return tracker.sendOwned(traceparent, () => tracker.capturedFetch(target, init))
  }

  async function relay(request, response, target, authorization, {
    streamUpload = false, timeoutMs = timeout, traceparent, contextHeaders = [],
  } = {}) {
    const credential = typeof authorization === 'function' ? await authorization() : authorization
    if (typeof credential !== 'string' || credential.length === 0) {
      throw new Error('The checked request carries no product authorization.')
    }
    const headers = new Headers({ authorization: credential })
    for (const name of ['accept', 'content-type', 'if-match', 'if-none-match', 'idempotency-key']) {
      const value = request.headers[name]
      if (typeof value === 'string') headers.set(name, value)
    }
    for (const [name, value] of contextHeaders) headers.set(name, value)
    if (traceparent !== undefined) headers.set('traceparent', traceparent)
    let body
    if (streamUpload) {
      // Like the deployed pass door, let the product enforce its own route's limit.
      const length = request.headers['content-length']
      if (!['GET', 'HEAD'].includes(request.method)
        && ((length !== undefined && length !== '0') || request.headers['transfer-encoding'] !== undefined)) {
        if (length !== undefined) headers.set('content-length', length)
        body = request.iterator({ destroyOnReturn: false })
      }
    } else if (['POST', 'PUT', 'PATCH'].includes(request.method)) {
      body = await readRequestBody(request, maxProductBodySize)
    }
    const upstream = await fetchRelay(target, {
      method: request.method,
      body, duplex: 'half',
      headers,
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    }, traceparent)
    const answer = await readResponseBody(upstream)
    const result = { ...responseSecurity }
    for (const name of ['content-type', 'etag', 'retry-after']) {
      const value = upstream.headers.get(name)
      if (value !== null) result[name] = value
    }
    // One well-formed trace context, so the page can tell the product's own
    // empty answers apart. Repeated values arrive joined and fail the test.
    const trace = upstream.headers.get('traceparent')
    if (trace !== null && answerTraceContext.test(trace)) result.traceparent = trace
    response.writeHead(upstream.status, result).end(answer)
    return upstream.status
  }

  // Relays one function call to the function host. The gateway mints a pass
  // for the call and sends it in place of any credential, with the call ID and
  // its trace context, the time left and the caller. The function's
  // clients bring the pass back on the internal listener for the products it
  // declares. The pass lives until its deadline or until the function host
  // releases it, so the gateway holds a bounded number and answers busy above
  // that, as the session service does. A webhook call brings the delivery
  // Session's check already verified, read in full.
  async function relayFunction(request, response, name, callId, below, query, generation, machineCall, run, sessionCall, pageDeadline,
    webhookBody) {
    const releaseGeneration = generation && generations.hold(generation)
    try {
      await relayGeneration(request, response, name, callId, below, query, generation, machineCall, run, sessionCall, pageDeadline,
        webhookBody)
    } finally {
      releaseGeneration?.()
    }
  }

  async function relayGeneration(request, response, name, callId, below, query, generation, machineCall, run, sessionCall, pageDeadline,
    webhookBody) {
    generations?.warn()
    const webhookCall = webhookBody !== undefined
    // A webhook delivery is answered as a service caller is.
    const serviceCall = Boolean(machineCall) || webhookCall
    const publicCall = !serviceCall && ((generation?.policy ?? policy).publicFunctions?.has(name) ?? false)
    const responseCallId = publicCall ? undefined : callId
    const limits = generation?.functionLimits ?? functionLimits
    const { bodyBytes: bodyLimit = defaultFunctionBodyBytes, stream } = Object.hasOwn(limits, name) ? limits[name] : {}
    const checkedTimeout = sessionCall === undefined ? Infinity : Number(sessionCall.get(functionCallHeaders.timeout))
    const checkedMaximum = webhookCall ? maxFunctionTimeoutSeconds : maxPageFunctionTimeoutSeconds
    if (sessionCall !== undefined
      && (!Number.isSafeInteger(checkedTimeout) || checkedTimeout < 1 || checkedTimeout > checkedMaximum * 1000)) {
      await session.release(sessionCall.get(functionCallHeaders.pass), 503)
      sendSessionProblem(response, 503, ['unavailable', 'Session service unavailable'])
      return
    }
    // A page call's time runs from its arrival at the gateway, Session admission included.
    const admittedAt = performance.now()
    const configuredTimeout = generation?.functionTimeouts[name] ?? initialTimeoutFor(name)
    const timeout = Math.floor(Math.min(configuredTimeout, run?.timeout ?? Infinity, checkedTimeout,
      (pageDeadline ?? Infinity) - admittedAt))
    const deadline = admittedAt + timeout
    // Upload and the host header keep the first-byte deadline. Only an explicit
    // productCalls opt-in extends the pass, and never into the gateway margin.
    const streamExtra = stream ? stream.maximumSeconds * 1000 - configuredTimeout : 0
    const streamDeadline = deadline + streamExtra
    const passDeadline = stream?.productCalls === true ? streamDeadline : deadline
    // A stream holds its slots through the answer margin unless released.
    const answerDeadline = deadline + answerMarginMs
    const callBound = stream ? streamDeadline + answerMarginMs : deadline
    const verifiedCaller = sessionCall === undefined ? undefined : checkedPersonCaller(sessionCall.get(functionCallHeaders.caller))
    const pageCallerKey = publicCall ? 'public' : serviceCall ? undefined : sessionCall === undefined
      ? callerKey : verifiedCaller && personCallerKey(verifiedCaller.person)
    if (!serviceCall && pageCallerKey === undefined) {
      if (sessionCall !== undefined) await session.release(sessionCall.get(functionCallHeaders.pass), 503)
      sendSessionProblem(response, 503, ['unavailable', 'Session service unavailable'])
      return
    }
    if (timeout < 1) {
      // A webhook provider retries only an answer that says when.
      sendFunctionProblem(response, webhookCall ? 503 : 504, responseCallId, functionTimeout, false,
        webhookCall ? { 'retry-after': '1' } : {})
      if (sessionCall !== undefined) await session.release(sessionCall.get(functionCallHeaders.pass), 504)
      return
    }
    // Admission can span a reload. Only the generation held for dispatch sets the pass duration.
    if (sessionCall !== undefined && passDeadline > deadline) {
      const maximum = publicCall ? maxPageFunctionTimeoutSeconds : maxFunctionTimeoutSeconds
      const extra = Math.min(streamExtra, maximum * 1000 - configuredTimeout)
      session.extendStreamPass(sessionCall.get(functionCallHeaders.pass), deadline, extra)
    }
    const relayController = new AbortController()
    const { signal } = relayController
    let activeDeadline = deadline
    let timer
    const expire = () => relayController.abort(new DOMException('The call deadline passed.', 'TimeoutError'))
    const armDeadline = until => {
      clearTimeout(timer)
      activeDeadline = until
      timer = setTimeout(expire, Math.ceil(until - performance.now()))
    }
    const checkDeadline = () => {
      if (performance.now() >= activeDeadline) expire()
      signal.throwIfAborted()
    }
    const replyRetryable = (status, problem, outcomeUnknown = true) => {
      sendFunctionProblem(response, serviceCall ? 503 : status, responseCallId, problem, outcomeUnknown,
        serviceCall ? { 'retry-after': '1' } : {})
    }
    let body = webhookBody
    let abortUpload
    try {
      if (!webhookCall && !['GET', 'HEAD'].includes(request.method)) {
        armDeadline(deadline)
        const interrupted = new Promise((_, reject) => {
          abortUpload = () => reject(signal.reason)
          signal.addEventListener('abort', abortUpload, { once: true })
        })
        body = await Promise.race([readRequestBody(request, bodyLimit, signal), interrupted])
      }
      checkDeadline()
    } catch (error) {
      const late = error?.name === 'TimeoutError'
      if (late) replyRetryable(504, functionTimeout, false)
      if (sessionCall !== undefined) {
        const status = late ? 504 : error instanceof RequestError ? error.status : 502
        await session.release(sessionCall.get(functionCallHeaders.pass), status)
      }
      if (late) return
      if (!(error instanceof RequestError) || error.status !== 413) throw error
      sendFunctionProblem(response, 413, responseCallId, bodyTooLarge, false)
      return
    } finally {
      clearTimeout(timer)
      if (abortUpload) signal.removeEventListener('abort', abortUpload)
    }
    const serviceMapping = generation?.functionServiceProducts ?? functionServiceProducts
    const productMapping = generation?.functionProducts ?? functionProducts
    const service = Object.hasOwn(serviceMapping, name) ? serviceMapping[name] : undefined
    const localPass = sessionCall === undefined
    const pass = localPass ? passes.mint({
      owner: machineCall?.client ?? passOwner, functionName: name, callId, deadline: passDeadline, callBound,
      declarationDigest: generation?.declarationDigest ?? declarationDigest,
      person: machineCall ? undefined : callerKey,
      products: machineCall || !Object.hasOwn(productMapping, name) ? [] : productMapping[name],
      serviceProducts: service?.products,
      forward: (request, response, id, path, query, authority) =>
        forwardProductCall(name, callId, passDeadline, request, response, id, path, query, authority === 'service' ? service.role : undefined),
    }) : sessionCall.get(functionCallHeaders.pass)
    if (pass === undefined) {
      if (machineCall) sendSessionProblem(response, 429, ['rate-limited', 'Too many requests'], { 'retry-after': '1' })
      else sendSessionProblem(response, 503, ['busy', 'Busy'], { 'retry-after': '1' })
      return
    }
    const releaseNotStarted = async status => {
      if (localPass) passes.end(pass)
      else await session.release(pass, status)
    }
    const headers = functionRequestHeaders(request, serviceCall, publicCall)
    if (functionKey) headers.set('x-registry-preview-function', functionKey)
    if (generation) headers.set(previewGenerationHeader, String(generation.id))
    headers.set('x-registry-preview-origin', browserOrigin())
    if (machineCall) headers.set(previewMachineHeader, '1')
    if (!serviceCall) headers.set(previewCallerHeader, pageCallerKey)
    let traceparent
    if (sessionCall === undefined) {
      headers.set(functionCallHeaders.pass, pass)
      headers.set(functionCallHeaders.id, callId)
      traceparent = callTraceparent(callId)
      headers.set('traceparent', traceparent)
      headers.set(functionCallHeaders.timeout, String(Math.max(0, Math.floor(deadline - performance.now()))))
      headers.set(functionCallHeaders.caller, machineCall
        ? callerHeader({ kind: 'service', via: machineCall.kind, role: machineCall.role, clientId: machineCall.client })
        : caller)
    } else {
      for (const name of Object.values(functionCallHeaders)) headers.set(name, sessionCall.get(name))
      for (const name of webhookCall ? webhookCallHeaders : []) {
        const value = sessionCall.get(name)
        if (value !== null) headers.set(name, value)
      }
      headers.set(functionCallHeaders.timeout, String(Math.max(0, Math.floor(deadline - performance.now()))))
      traceparent = sessionCall.get('traceparent')
      headers.set('traceparent', traceparent)
    }
    if (run) {
      headers.set('registry-call-run-id', run.id)
      headers.set('registry-call-run-step', run.step)
      headers.set('registry-call-run-attempt', run.attempt)
    }
    let upstream
    let dispatched = false
    const cancelRelay = () => relayController.abort()
    response.once('close', cancelRelay)
    try {
      // Only the configured origin supplies the authority. The admitted route supplies the path and query.
      const target = new URL(applicationOrigin)
      target.pathname = '/functions/' + name + below
      target.search = query
      checkDeadline()
      const reportPublicResponse = publicCall
        ? generation?.handlers?.get(name)?.expectPublicResponse?.(callId)
        : undefined
      if (reportPublicResponse !== undefined) {
        const report = () => {
          response.off('finish', report)
          response.off('close', report)
          reportPublicResponse(response.headersSent ? response.statusCode : 500)
        }
        response.once('finish', report)
        response.once('close', report)
        if (response.destroyed) report()
      }
      if (response.destroyed) return releaseNotStarted(502)
      armDeadline(answerDeadline)
      let restartIdle
      if (stream) {
        const idleMs = stream.idleSeconds * 1000 + answerMarginMs
        restartIdle = () => armDeadline(Math.min(callBound, performance.now() + idleMs))
      }
      dispatched = true
      upstream = await functionRelay(target, {
        method: request.method, body, headers, signal,
      }, traceparent)
      // An upstream cut must also interrupt a wait for a slow caller to drain.
      upstream.once('error', cancelRelay)
      if (upstream.headers[previewNotStartedHeader] === '1') await releaseNotStarted(upstream.statusCode)
      const answerHeaders = publicCall
        ? publicFunctionAnswerHeaders(upstream.headers)
        : functionAnswerHeaders(upstream.headers, callId)
      await relayFunctionAnswer(upstream, response, answerHeaders, signal, checkDeadline, restartIdle)
    } catch (error) {
      upstream?.destroy()
      // A plain answer cut at the binding's deadline is still a timeout during the gateway margin.
      const late = error?.name === 'TimeoutError' || error?.cause?.name === 'TimeoutError'
        || signal.reason?.name === 'TimeoutError' || performance.now() >= (stream ? activeDeadline : deadline)
      const refused = upstream === undefined && isConnectionRefused(error)
      const mayHaveStarted = dispatched && !refused
      if (!mayHaveStarted) await releaseNotStarted(late ? 504 : refused ? 503 : 502)
      if (response.destroyed) return
      if (!publicCall) log('Function ' + name + ' call ' + callId + (late ? ' did not answer in time.' : ' could not complete.'))
      if (response.headersSent) {
        response.destroy()
        return
      }
      if (late) {
        replyRetryable(504, functionTimeout, mayHaveStarted)
        return
      }
      if (refused) {
        sendFunctionProblem(response, 503, responseCallId, functionNotStarted, false, { 'retry-after': '1' })
        return
      }
      replyRetryable(502, functionUpstreamFailed, mayHaveStarted)
    } finally {
      clearTimeout(timer)
      response.off('close', cancelRelay)
    }
  }

  // Forwards one product call a function made with its pass, from the
  // internal listener, with this actor's own credential for that product and
  // the access profile the gateway pins. Each call carries the pass's trace
  // context. Refusals are marked, with no detail.
  async function forwardProductCall(name, callId, deadline, request, response, id, path, rawQuery, role) {
    const refuse = () => {
      log('Function ' + name + ' call ' + callId + ': a call to ' + id + ' was refused.')
      sendSessionProblem(response, 403)
    }
    const runtimeId = functionProductAliases.get(id) ?? id
    const roleProducts = role !== undefined && Object.hasOwn(serviceProducts, role) ? serviceProducts[role] : undefined
    const product = role === undefined ? products.get(runtimeId)
      : roleProducts && Object.hasOwn(roleProducts, id) ? roleProducts[id] : undefined
    // The pass listener already checked each product path segment.
    if (!product || path.length + rawQuery.length > 8192) {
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
        if (shouldPinAccessProfile(product.kind, path)) {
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
        streamUpload: true, timeoutMs: Math.max(1, Math.ceil(deadline - performance.now())),
        traceparent: callTraceparent(callId),
      })
    } catch (error) {
      log('Function ' + name + ' call ' + callId + ': a call to ' + id + ' could not complete.')
      const timedOut = error?.name === 'TimeoutError'
      sendFunctionProblem(response, timedOut ? 504 : 502, callId, timedOut ? functionTimeout : functionUpstreamFailed)
    }
  }

  // A webhook delivery reaches its function only through Session's webhook
  // check, which verifies the provider's exact bytes and admits the call with
  // its own pass. It grants no page or machine caller. A path token reaches
  // Session alone: the function and the logs never see it.
  async function relayWebhook(request, response, rawPath, rawTarget, query, arrived) {
    const [name, token, ...extra] = rawPath.slice(webhookFunctionPrefix.length + 1).split('/')
    const generation = generations?.current()
    if (!applicationOrigin || typeof session?.webhookCheck !== 'function'
      || !(generation?.policy ?? policy).webhookFunctions.has(name)
      || extra.length > 0 || (token !== undefined && !plainSegment(token))) {
      sendSessionProblem(response, 404, ['not-found', 'Not found'])
      return
    }
    if (request.method !== 'POST') {
      sendError(response, 405, 'Method not allowed', { ...responseSecurity, allow: 'POST' })
      return
    }
    // A repeated header would reach the check as one joined value, so it
    // fails as a failed signature does.
    if (webhookCheckHeaders.some(header => (request.headersDistinct[header]?.length ?? 0) > 1)) {
      sendSessionProblem(response, 401, ['refused', 'Forbidden'])
      return
    }
    const limits = generation?.functionLimits ?? functionLimits
    const { bodyBytes = defaultFunctionBodyBytes } = Object.hasOwn(limits, name) ? limits[name] : {}
    // The call's time runs from its arrival, Session's check included.
    const deadline = arrived + (generation?.functionTimeouts[name] ?? initialTimeoutFor(name))
    let body
    try {
      body = await readRequestBody(request, Math.min(bodyBytes, maxWebhookBodyBytes))
    } catch (error) {
      if (!(error instanceof RequestError)) throw error
      sendFunctionProblem(response, 413, undefined, bodyTooLarge, false)
      return
    }
    const decision = await session.webhookCheck({
      method: 'POST', target: rawTarget, headers: new Headers(request.headers), body,
    }, { deadline })
    if (decision.kind === 'expired') {
      sendFunctionProblem(response, 503, newCallId(), functionTimeout, false, { 'retry-after': '1' })
      return
    }
    if (decision.kind === 'answer') {
      if (decision.pass !== undefined) await session.release(decision.pass, decision.response.status)
      let answer = decision.response
      // The provider retries an unavailable Session only when told when.
      if (answer.status === 503 && !answer.headers.has('retry-after')) {
        const headers = new Headers(answer.headers)
        headers.set('retry-after', '1')
        answer = new Response(answer.body, { status: 503, headers })
      }
      await sendFetchResponse(response, answer)
      return
    }
    const checked = decision.headers
    if (!validSessionCall(checked, false, true)) {
      await session.release(checked.get(functionCallHeaders.pass), 503)
      sendSessionProblem(response, 503, ['unavailable', 'Session service unavailable'], { 'retry-after': '1' })
      return
    }
    const callId = checked.get(functionCallHeaders.id)
    response.setHeader(functionCallHeaders.id, callId)
    // Session admission can span a code reload. Select again immediately
    // before relayFunction synchronously leases the generation.
    const dispatchGeneration = generations?.current()
    if (!(dispatchGeneration?.policy ?? policy).webhookFunctions.has(name)) {
      await session.release(checked.get(functionCallHeaders.pass), 404)
      sendSessionProblem(response, 404, ['not-found', 'Not found'])
      return
    }
    await relayFunction(request, response, name, callId, '', query, dispatchGeneration, undefined, undefined, checked, deadline, body)
  }

  function ownHost(request) {
    return request.headersDistinct.host?.length === 1
      && (request.headers.host === new URL(origin).host || request.headers.host === publicHost)
  }

  function issuerRoute(path) {
    return issuer !== undefined && (path === issuerPrefix || path.startsWith(issuerPrefix + '/'))
  }

  async function route(request, response) {
    const arrived = performance.now()
    const { method, url: rawTarget, headers } = request
    const [rawPath, ...search] = rawTarget.split('?')
    if (!ownHost(request)) {
      throw new RequestError(403, publicOrigin === undefined ? 'Use the local preview address' : 'Use the configured preview address')
    }
    // Only the gateway sets a call header, on a call it admits to a function.
    // The pass works only on the internal listener. The binding's outcome
    // header only reaches the caller on an answer.
    for (const name of Object.keys(headers)) if (isReservedFunctionRequestHeader(name)) delete headers[name]
    for (const name of Object.keys(request.headersDistinct)) {
      if (isReservedFunctionRequestHeader(name)) delete request.headersDistinct[name]
    }
    if (method === 'GET' && rawTarget === healthPath) {
      response.writeHead(204, responseSecurity).end()
      return
    }
    // When publicOrigin is set, refuse a loopback Host on requests that carry
    // browser signals or target browser-facing paths. Runner probes (health
    // checks above, function calls) use the loopback Host without browser
    // headers and reach non-sensitive paths, so they still work.
    if (publicOrigin !== undefined && isLoopbackHost(headers.host) && headers.host.toLowerCase() !== publicHost) {
      const browserPath = issuerRoute(rawPath) || rawPath === '/session' || rawPath.startsWith('/session/')
      if (browserPath || hasBrowserSignals(headers)) {
        throw new RequestError(421, 'Misdirected request')
      }
    }
    if (publicOrigin !== undefined && headers.origin !== undefined
      && (request.headersDistinct.origin?.length !== 1 || headers.origin !== publicOrigin)) {
      throw new RequestError(403, 'Invalid origin')
    }
    if (issuerRoute(rawPath)) {
      const path = rawPath.slice(issuerPrefix.length)
      if (rawTarget.length > 8192 || !((path === '/authorize' && ['GET', 'POST'].includes(method)) || (path === '/logout' && method === 'GET'))) {
        throw new RequestError(404, 'Unknown preview route')
      }
      if (path === '/logout' && (request.headersDistinct['sec-fetch-site']?.length !== 1
        || headers['sec-fetch-site'] !== 'same-origin')) {
        throw new RequestError(403, 'Issuer sign-out requires same-origin navigation')
      }
      if (method === 'POST' && headers.origin !== publicOrigin) {
        throw new RequestError(403, 'Invalid origin')
      }
      const sent = new Headers()
      const cookie = headers.cookie?.split(';').map(pair => pair.trim()).filter(pair => pair.startsWith(issuerCookie))
      if (cookie?.length === 1) sent.set('cookie', cookie[0])
      if (typeof headers['content-type'] === 'string') sent.set('content-type', headers['content-type'])
      const body = method === 'POST' ? await readRequestBody(request, 16 * 1024) : undefined
      const answer = await fetch(issuer + path + (search.length ? '?' + search.join('?') : ''), {
        method, headers: sent, body, redirect: 'manual', signal: AbortSignal.timeout(5000),
      })
      const browserHeaders = { ...responseSecurity }
      for (const name of ['cache-control', 'content-type', 'content-security-policy', 'referrer-policy']) {
        const value = answer.headers.get(name)
        if (value !== null) browserHeaders[name] = value
      }
      const location = answer.headers.get('location')
      if (location !== null || (answer.status >= 300 && answer.status < 400)) {
        const destination = location === null ? null : URL.parse(location)
        const expected = path === '/logout' ? '/session/signed-out' : '/session/callback'
        if (destination?.origin !== publicOrigin || destination.pathname !== expected
          || destination.username || destination.password || destination.hash) {
          await answer.body?.cancel()
          throw new RequestError(502, 'Invalid issuer redirect')
        }
        browserHeaders.location = destination.href
      }
      const cookies = answer.headers.getSetCookie().filter(value => validIssuerSetCookie(value, issuerCookie, publicOrigin !== undefined))
      if (cookies.length === 1) browserHeaders['set-cookie'] = cookies
      let bytes
      try {
        bytes = await readResponseBody(answer)
      } catch {
        throw new RequestError(502, 'Cannot read issuer response')
      }
      response.writeHead(answer.status, browserHeaders).end(bytes)
      return
    }
    const sessionRequest = (target = rawTarget) => ({ method, target, headers: new Headers(request.headers) })
    if (session !== undefined && (rawPath === '/session' || rawPath.startsWith('/session/'))) {
      const body = ['GET', 'HEAD'].includes(method) ? undefined : await readRequestBody(request, maxProductBodySize)
      await sendFetchResponse(response, await session.public({ ...sessionRequest(), body }))
      return
    }
    if (holdsPrefix(webhookFunctionPrefix, rawPath)) {
      await relayWebhook(request, response, rawPath, rawTarget, search.length ? '?' + search.join('?') : '', arrived)
      return
    }
    // Casework reaches the current-source API on its run-private listener.
    // Keep that handoff hidden without reserving ordinary authored pages and
    // assets below /source on the public preview origin.
    if (privateSourceRelay && (rawPath === '/source/v1' || rawPath.startsWith('/source/v1/'))) {
      throw new RequestError(404, 'Unknown preview route')
    }
    const active = generations?.current()
    const files = active?.staticFiles ?? initialFiles
    const built = !devUi && active?.staticFiles !== undefined
    const eventsRequest = built && rawPath === eventsPath
    const authoredModule = moduleRoute(rawPath)
    const isApi = isApiPath(rawPath) || authoredModule !== undefined
    let liveRoute
    if (devUi && !isApi && ['GET', 'HEAD'].includes(method)) {
      liveRoute = devUiRoute(rawTarget)
      if (liveRoute === undefined || privateDevUiPath(liveRoute.path)
        || isApiPath(liveRoute.path) || moduleRoute(liveRoute.path) !== undefined) {
        throw new RequestError(404, 'Unknown preview route')
      }
    }
    const [, prefix, legacyId, ...rest] = rawPath.split('/')
    const id = moduleRoutes === undefined ? legacyId : authoredModule?.product
    const legacyProduct = prefix !== 'registry' ? undefined
      : session === undefined ? products.get(legacyId) : browserProduct(products, legacyId, productId)
    const product = moduleRoutes === undefined ? legacyProduct : products.get(id)
    const readablePageRequest = headers['registry-client'] === 'page'
      && (headers.origin === undefined || headers.origin === browserOrigin())
      && (headers['sec-fetch-site'] === undefined || headers['sec-fetch-site'] === 'same-origin')
    if ((eventsRequest || authoredModule !== undefined || (session !== undefined && rawPath.startsWith('/registry/'))) && !readablePageRequest) {
      throw new RequestError(403, 'Open the service page to make this request')
    }
    if (session !== undefined && moduleRoutes === undefined && prefix === 'registry'
      && products.has(id) && product === undefined) {
      throw new RequestError(404, 'Unknown preview route')
    }
    if (session !== undefined && rawTarget === '/_rstack/actor') {
      throw new RequestError(404, 'Unknown preview route')
    }
    // Envoy runs its CSRF filter before Session for signed page functions.
    const functionPrefix = [pageFunctionPrefix, machineFunctionPrefix]
      .find(prefix => rawPath === prefix || rawPath.startsWith(prefix + '/'))
    const machineRoute = functionPrefix === machineFunctionPrefix
    const generation = functionPrefix ? generations?.current() : undefined
    const functionPolicy = generation?.policy ?? policy
    const [name, ...below] = functionPrefix ? rawPath.slice(functionPrefix.length + 1).split('/') : []
    const publicCall = !machineRoute && (functionPolicy.publicFunctions?.has(name) ?? false)
    // A page function's deadline starts here, before Session admission.
    const pageDeadline = functionPrefix === pageFunctionPrefix && functionPolicy.functions.has(name)
      ? arrived + (generation?.functionTimeouts[name] ?? initialTimeoutFor(name)) : undefined
    // Session's own deadline answer has no checked call ID yet, so it names a fresh one.
    const sendAdmissionTimeout = () => sendFunctionProblem(response, 504, publicCall ? undefined : newCallId(), functionTimeout, false)
    const foreignOrigin = headers.origin !== undefined && headers.origin !== browserOrigin()
    const pageFunctionWrite = csrfMethods.has(method)
      && (rawPath === pageFunctionPrefix || rawPath.startsWith(pageFunctionPrefix + '/'))
    const referer = request.headersDistinct.referer
    const source = pageFunctionWrite && publicOrigin !== undefined && referer?.length === 1
      ? URL.parse(referer[0]) : null
    if (!publicCall && pageFunctionWrite && (publicOrigin === undefined
      ? csrfSourceAuthority(headers) !== headers.host
      : headers.origin === undefined && (source?.protocol !== 'https:' || source.origin !== publicOrigin
        || source.username || source.password))) {
      response.writeHead(403, { ...responseSecurity, 'content-type': 'text/plain' }).end('Invalid origin')
      return
    }
    let selectedFunctionActor
    if (session !== undefined && functionPrefix === pageFunctionPrefix && !publicCall) {
      if (!cleanFunctionPath(rawPath)) {
        sendSessionProblem(response, 403, ['refused', 'Forbidden'])
        return
      }
      if (!applicationOrigin || !functionPolicy.functions.has(name)) {
        sendSessionProblem(response, 404, ['not-found', 'Not found'])
        return
      }
      if (hasCallContextHeader(headers)
        || !readablePageRequest
        || (!pageFunctionWrite && !['GET', 'HEAD'].includes(method) && headers.origin !== browserOrigin())) {
        response.setHeader(functionCallHeaders.id, newCallId())
        sendSessionProblem(response, 403)
        return
      }
      if (sourceHeaders.some(name => Object.hasOwn(headers, name))) {
        throw new RequestError(403, 'A page cannot send a source credential')
      }
      const actorRequest = sessionRequest()
      const declaredActors = new Set(policy.actors.keys())
      const actorOptions = { deadline: pageDeadline }
      const selected = moduleRoutes === undefined
        ? await session.actor(actorRequest, declaredActors, actorOptions)
        : await session.actor(actorRequest, declaredActors, moduleRoutes, actorOptions)
      if (selected.kind === 'expired') {
        sendAdmissionTimeout()
        return
      }
      if (selected.kind === 'answer') {
        if (!selected.response.headers.has(functionCallHeaders.id)) response.setHeader(functionCallHeaders.id, newCallId())
        await sendFetchResponse(response, selected.response)
        return
      }
      selectedFunctionActor = selected.actor
      const admitted = functionPolicy.functionActors.get(name)
      if (admitted !== undefined && !admitted.has(selectedFunctionActor)) {
        response.setHeader(functionCallHeaders.id, newCallId())
        sendSessionProblem(response, 403)
        return
      }
    }
    const assetType = files?.get(rawPath)?.type
    const publicAsset = !devUi && method === 'GET' && rawPath !== '/' && !isApi
      && !scopedSessionPage(rawPath) && assetType !== undefined && assetType !== 'text/html; charset=utf-8'
    if (publicCall) {
      if (session === undefined) throw new RequestError(503, 'Session service unavailable')
      if (!cleanFunctionPath(rawPath)) throw new RequestError(403, 'Invalid public function path')
    }
    const check = sessionRequest(liveRoute?.target)
    if (publicCall) {
      check.headers.delete('cookie')
      for (const header of sourceHeaders) check.headers.delete(header)
    }
    const sessionChecked = session === undefined || publicAsset
      || rawPath === machineFunctionPrefix || rawPath.startsWith(machineFunctionPrefix + '/')
      ? undefined
      : liveRoute !== undefined
        ? await checkLiveDevRoute(check, liveRoute.path, { deadline: pageDeadline })
        : await session.check(check, { deadline: pageDeadline })
    if (sessionChecked?.kind === 'expired') {
      sendAdmissionTimeout()
      return
    }
    if (sessionChecked?.kind === 'answer') {
      if (functionPrefix === pageFunctionPrefix) {
        if (sessionChecked.pass !== undefined) await session.release(sessionChecked.pass, sessionChecked.response.status)
        if (!publicCall && !sessionChecked.response.headers.has(functionCallHeaders.id)) {
          response.setHeader(functionCallHeaders.id, newCallId())
        }
      }
      await sendFetchResponse(response, sessionChecked.response, publicCall)
      return
    }
    const checkedHeaders = sessionChecked?.headers
    const actorRequest = actor !== null && method === 'GET' && rawTarget === '/_rstack/actor'
    if (actorRequest || eventsRequest) {
      if (!readablePageRequest) throw new RequestError(403, 'Open the service page to make this request')
      if (method !== 'GET') throw new RequestError(404, 'Unknown preview route')
      response.writeHead(200, { ...responseSecurity, 'content-type': 'application/json' })
        .end(JSON.stringify(actorRequest ? { actor } : active.id))
      return
    }
    if (built && reloadPage && method === 'GET' && rawPath === reloadScriptPath) {
      response.writeHead(200, { ...responseSecurity, 'content-type': 'text/javascript; charset=utf-8' }).end(reloadScript)
      return
    }
    if (liveRoute !== undefined) {
      await devUi.page(request, response, browserOrigin())
      return
    }
    const suffixStart = authoredModule === undefined
      ? 1
      : authoredModule.prefix.length + (authoredModule.prefix.endsWith('/') ? 0 : 1)
    const routeSuffix = rawPath.slice(suffixStart)
    if (!rawPath.startsWith('/') || rawTarget.length > 8192 || rawTarget.includes('#') ||
      (!functionPrefix && rawPath !== '/' && !routeSuffix.split('/').every(part => segment.test(part)))) {
      throw new RequestError(404, 'Unknown preview route')
    }
    if (functionPrefix && !cleanFunctionPath(rawPath)) {
      sendSessionProblem(response, machineRoute ? 401 : 403, ['refused', 'Forbidden'],
        machineRoute ? { 'www-authenticate': 'Bearer' } : {})
      return
    }
    const url = new URL(rawPath + (search.length ? '?' + search.join('?') : ''), browserOrigin())
    if (machineRoute) {
      const refuse = () => sendSessionProblem(response, 401, ['refused', 'Forbidden'], { 'www-authenticate': 'Bearer' })
      if (hasCallContextHeader(headers)) return refuse()
      // Authenticate before disclosing whether the function has a machine route.
      const identity = verifyMachineToken?.(request.headersDistinct.authorization)
      if (!identity) return refuse()
      const callers = Object.hasOwn(machine.functions, name) ? machine.functions[name] : undefined
      if (!applicationOrigin || !(functionPolicy.functions.has(name) || functionPolicy.coordinatorFunctions.has(name))
        || !callers || Object.keys(callers).length === 0) {
        sendSessionProblem(response, 404, ['not-found', 'Not found'])
        return
      }
      const { client, scopes } = identity
      if (!Object.hasOwn(callers, client) || !scopes.includes('function:' + name)) return refuse()
      const machineCall = { ...callers[client], client }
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
        run.timeout = Math.floor(Math.min(generation?.functionTimeouts[name] ?? initialTimeoutFor(name), run.timeout) - (performance.now() - arrived))
        if (run.timeout <= 0) {
          return refuseRun(504, 'coordinator-timeout', 'Coordinator call timed out')
        }
      }
      await relayFunction(request, response, name, callId, below.map(part => '/' + part).join(''), url.search, generation, machineCall, run)
      return
    }
    if (functionPrefix && (!applicationOrigin || !functionPolicy.functions.has(name))) {
      sendSessionProblem(response, 404, ['not-found', 'Not found'])
      return
    }

    const staticRead = method === 'GET' || (method === 'HEAD' && sessionChecked?.kind === 'allow')
    if (files && !isApi && staticRead) {
      const file = files.get(rawPath === '/' ? policy.page : rawPath)
      if (file) {
        response.writeHead(200, {
          ...responseSecurity,
          'content-type': file.type,
          'content-security-policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        })
        if (method === 'HEAD') {
          response.end()
        } else if (built && reloadPage && file.type === 'text/html; charset=utf-8') {
          response.write(file.data)
          response.end('<script src="' + reloadScriptPath + '?generation=' + active.id + '"></script>')
        } else {
          response.end(file.data)
        }
        return
      }
      if (rawPath === '/favicon.ico') {
        response.writeHead(204, responseSecurity).end()
        return
      }
    }
    if (!publicCall && (headers['registry-client'] !== 'page'
      || foreignOrigin
      || (headers['sec-fetch-site'] !== undefined && headers['sec-fetch-site'] !== 'same-origin')
      || (!pageFunctionWrite && !['GET', 'HEAD'].includes(method) && headers.origin !== browserOrigin()))) {
      if (functionPrefix) {
        response.setHeader(functionCallHeaders.id, newCallId())
        sendSessionProblem(response, 403)
        return
      }
      throw new RequestError(403, 'Open the service page to make this request')
    }
    // Source credentials belong to the private review door.
    if (!publicCall && sourceHeaders.some(name => Object.hasOwn(headers, name))) {
      throw new RequestError(403, 'A page cannot send a source credential')
    }
    // A function takes any method, on its own path or below it, with a query.
    if (functionPrefix) {
      // Every answer to the call names it, its refusals and failures included,
      // as the session service names each function call it decides on, so a
      // page can report the call.
      if (session !== undefined && !validSessionCall(checkedHeaders, publicCall)) {
        await session.release(checkedHeaders?.get(functionCallHeaders.pass), 503)
        sendSessionProblem(response, 503, ['unavailable', 'Session service unavailable'])
        return
      }
      const callId = session === undefined ? newCallId() : checkedHeaders.get(functionCallHeaders.id)
      if (typeof callId !== 'string' || !/^[0-9a-f]{32}$/u.test(callId)) {
        if (session !== undefined) await session.release(checkedHeaders?.get(functionCallHeaders.pass), 503)
        sendSessionProblem(response, 503, ['unavailable', 'Session service unavailable'])
        return
      }
      if (!publicCall) response.setHeader(functionCallHeaders.id, callId)
      // Session admission can span a code reload. Select again immediately
      // before relayFunction synchronously leases the generation, and confirm
      // the selected build still admits the checked function and actor.
      const dispatchGeneration = generations?.current()
      const dispatchPolicy = dispatchGeneration?.policy ?? policy
      if (!applicationOrigin || !dispatchPolicy.functions.has(name) || (dispatchPolicy.publicFunctions?.has(name) ?? false) !== publicCall) {
        if (session !== undefined) await session.release(checkedHeaders.get(functionCallHeaders.pass), 404)
        sendSessionProblem(response, 404, ['not-found', 'Not found'])
        return
      }
      // A function the plan names actors for admits only those, as the session
      // service admits only the page caller roles a function declares, and
      // refuses the others before it mints a pass.
      const selectedActor = session === undefined ? signedIn : selectedFunctionActor
      const admitted = dispatchPolicy.functionActors.get(name)
      if (!publicCall && ((moduleRoutes !== undefined && session.callActor(checkedHeaders) !== selectedActor)
        || (admitted !== undefined && !admitted.has(selectedActor)))) {
        if (session !== undefined) await session.release(checkedHeaders.get(functionCallHeaders.pass), 403)
        sendSessionProblem(response, 403)
        return
      }
      const serviceMapping = dispatchGeneration?.functionServiceProducts ?? functionServiceProducts
      if (session !== undefined && !publicCall && Object.hasOwn(serviceMapping, name)) {
        const caller = checkedPersonCaller(checkedHeaders.get(functionCallHeaders.caller))
        // Local claimants historically used the actor alias as their sign-in kind.
        if (caller.person.signInKind === 'preview') {
          if (caller.person.claims.rstack_dev_actor !== selectedActor) {
            await session.release(checkedHeaders.get(functionCallHeaders.pass), 403)
            sendSessionProblem(response, 403)
            return
          }
          caller.person.signInKind = selectedActor
          checkedHeaders.set(functionCallHeaders.caller, callerHeader(caller))
        }
      }
      await relayFunction(request, response, name, callId, below.map(part => '/' + part).join(''), url.search, dispatchGeneration,
        undefined, undefined, checkedHeaders, pageDeadline)
      return
    }
    const productPath = authoredModule?.rewrite != null
      ? authoredModule.rewrite + rawPath.slice(authoredModule.prefix.length)
      : authoredModule !== undefined ? rawPath : '/' + rest.join('/')
    if (product && productPath.startsWith('/v1/')) {
      let allows = product.allows
      let selectedProfile = product.profile
      let authorization = product.authorization
      let contextHeaders
      if (session !== undefined) {
        authorization = checkedHeaders?.get('authorization')
        if (authoredModule === undefined && typeof authorization !== 'string') {
          sendSessionProblem(response, 503, ['unavailable', 'Session service unavailable'])
          return
        }
        const selected = session.accessActor(checkedHeaders, sessionProducts === undefined ? undefined : id)
        if (selected === undefined || !policy.actors.has(selected.actor)) {
          sendSessionProblem(response, 403, ['refused', 'Forbidden'])
          return
        }
        allows = policy.actors.get(selected.actor)?.[product.kind] ?? (() => false)
        selectedProfile = selected.profile
        contextHeaders = sessionCallContext(checkedHeaders)
      }
      if (allows(method, productPath)) {
        if (session === undefined && (selectedProfile === null || selectedProfile === undefined)) {
          // A product that selects no profile by query takes no query at all.
          if (url.search) throw new RequestError(404, 'Unknown preview route')
        } else if (selectedProfile !== null) {
          const requestedProfiles = url.searchParams.getAll('accessProfile')
          if (requestedProfiles.length > 1 || requestedProfiles.some(value => value !== selectedProfile)) {
            throw new RequestError(403, 'The request selects another access profile')
          }
          if (shouldPinAccessProfile(product.kind, productPath)) {
            url.searchParams.set('accessProfile', selectedProfile)
          }
        }
        if (authoredModule === undefined) {
          await relay(request, response, product.origin + productPath + url.search, authorization, { contextHeaders })
        } else {
          // Keep the authority fixed before assigning a checked local route.
          const target = new URL(product.origin)
          target.pathname = productPath
          target.search = url.search
          const status = await relay(request, response, target, authorization, { contextHeaders })
          if (status === 401 || status === 403) log('eSignet preview refused at product call.')
        }
        return
      }
    }
    throw new RequestError(404, 'Unknown preview route')
  }

  const server = createServer({
    requestTimeout: transportTimeout,
    headersTimeout: timeout,
    connectionsCheckingInterval: 1000,
  }, (request, response) => {
    route(request, response).catch((error) => {
      if (response.destroyed || response.headersSent) return
      if (!(error instanceof RequestError)) console.error('The preview could not complete a request.')
      sendError(response, error instanceof RequestError ? error.status : 502,
        error instanceof RequestError ? error.message : 'Preview service unavailable')
    })
  })
  if (devUi) {
    server.on('upgrade', (request, socket, head) => {
      void (async () => {
        const route = devUiRoute(request.url)
        if (!ownHost(request)) {
          rejectUpgrade(socket, 403)
          return
        }
        if (publicOrigin !== undefined && isLoopbackHost(request.headers.host)
          && request.headers.host.toLowerCase() !== publicHost) {
          rejectUpgrade(socket, 421)
          return
        }
        if (request.headersDistinct.origin?.length !== 1 || request.headers.origin !== browserOrigin()
          || request.method !== 'GET' || request.headers.upgrade?.toLowerCase() !== 'websocket'
          || route === undefined || issuerRoute(route.path) || privateDevUiPath(route.path) || isApiPath(route.path) || moduleRoute(route.path) !== undefined) {
          rejectUpgrade(socket, 403)
          return
        }
        if (session !== undefined) {
          const decision = await checkLiveDevRoute(
            { method: request.method, target: route.target, headers: new Headers(request.headers) },
            route.path,
          )
          if (decision.kind !== 'allow') {
            rejectUpgrade(socket, decision.kind === 'answer' ? decision.response.status : 504)
            return
          }
        }
        devUi.upgrade(request, socket, head)
      })().catch(() => rejectUpgrade(socket, 503))
    })
  }
  server.setTimeout(transportTimeout, socket => socket.destroy())
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', resolve)
  })
  origin = 'http://127.0.0.1:' + server.address().port
  return {
    origin,
    close() {
      devUi?.close()
      return new Promise((resolve, reject) => {
        server.close(error => error ? reject(error) : resolve())
        server.closeAllConnections()
      })
    },
  }
}
