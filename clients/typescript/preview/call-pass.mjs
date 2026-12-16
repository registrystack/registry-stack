import { createHash, randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { defaultFunctionTimeoutSeconds, localId, maxFunctionTimeoutSeconds } from './config.mjs'
import { singleLogLine } from './log.mjs'

// The headers the gateway sets on a call it admits to a function. A copy of
// `functionCallHeaders` in the client package's core.ts, which the preview
// tests hold this one equal to, because the published preview does not ship
// that file.
export const functionCallHeaders = Object.freeze({
  pass: 'registry-call-pass',
  id: 'registry-call-id',
  timeout: 'registry-call-timeout',
  caller: 'registry-call-caller',
})

// The headers a function's binding sends to the internal listener beside the
// pass. A copy of `functionDoorHeaders` in core.ts, held equal by the tests.
export const functionDoorHeaders = Object.freeze({
  authority: 'registry-function-authority',
  declarationDigest: 'registry-declaration-digest',
  bundleDigest: 'registry-bundle-digest',
  status: 'registry-function-status',
  productRefused: 'registry-function-product-refused',
})

// Only the session service's check sets a header whose name starts with this
// prefix, so the gateway removes every such header, in any letter case, from
// every request it receives and every answer it relays.
export const isCallHeader = name => name.toLowerCase().startsWith('registry-call-')

// A call's ID: 32 lower-case hex, which is also the call's W3C trace ID.
export const newCallId = () => randomBytes(16).toString('hex')

// The trace context a call's requests carry, in place of any other.
export const callTraceparent = callId => '00-' + callId + '-' + randomBytes(8).toString('hex') + '-01'

// One fact about a person: text of 1 to 1024 characters with no control
// character, as a function's binding reads it back.
const personFact = value => typeof value === 'string' && value.length >= 1 && value.length <= 1024
  && !/[\u0000-\u001f\u007f-\u009f]/u.test(value)

// The caller of a person's page call, as the session service names them: the
// run's subject and issuer for the actor, and the actor as the sign-in kind.
// The preview stores no sign-in claims. It refuses facts a function could not
// read back.
export function pageCaller(person) {
  const keys = typeof person === 'object' && person !== null && !Array.isArray(person) ? Object.keys(person) : undefined
  if (keys === undefined || keys.some(key => !['subject', 'issuer', 'signInKind'].includes(key))
    || !personFact(person.subject) || !personFact(person.issuer) || !personFact(person.signInKind)) {
    throw new Error('The preview person needs a subject, an issuer and a sign-in kind.')
  }
  const { subject, issuer, signInKind } = person
  return { kind: 'person', via: 'page', person: { subject, issuer, signInKind, claims: {} } }
}

// The caller of a call Coordinator makes on the function host.
export const coordinatorCaller = Object.freeze({ kind: 'service', via: 'coordinator', role: null })

// The caller header's value: base64url, without padding, of the caller's JSON.
export const callerHeader = caller => Buffer.from(JSON.stringify(caller)).toString('base64url')
export const publicCallerHeader = callerHeader({ kind: 'public', via: 'public' })

// A function call's deadline, from its arrival at the gateway, when the
// function declares no timeout.
export const functionTimeoutMs = defaultFunctionTimeoutSeconds * 1000

// Each function's timeout in milliseconds, from a map by function name in
// which a function left out has the default. A value the run would not honour
// is refused, never replaced.
export function functionTimeoutFor(functionTimeouts = {}) {
  if (typeof functionTimeouts !== 'object' || functionTimeouts === null || Array.isArray(functionTimeouts)
    || Object.values(functionTimeouts).some(ms => !Number.isSafeInteger(ms) || ms < 1 || ms > maxFunctionTimeoutSeconds * 1000)) {
    throw new Error("Expected each function's timeout as whole milliseconds up to 900 seconds.")
  }
  return name => Object.hasOwn(functionTimeouts, name) ? functionTimeouts[name] : functionTimeoutMs
}

// A pass, as the session service mints one: `rsp1_`, the boot ID of the run
// that minted it, `_`, and 32 random bytes in base64url, so a scanner
// recognises one that leaked and a pass from an earlier run is told apart.
const passPattern = /^Bearer (rsp1_([a-z2-7]{8})_[A-Za-z0-9_-]{43})$/u

// 8 characters of lower-case base32: 40 random bits.
function newBootId() {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567'
  let bits = 0n
  for (const byte of randomBytes(5)) bits = (bits << 8n) | BigInt(byte)
  let id = ''
  for (let shift = 35n; shift >= 0n; shift -= 5n) id += alphabet[Number((bits >> shift) & 31n)]
  return id
}

// Where a function host gives a pass back, as on the session service.
export const releasePath = '/registry-call-pass'

// The store keeps a digest of each pass, never the pass itself.
const digest = pass => createHash('sha256').update(pass).digest('base64url')

// The live passes one owner may hold, as the session service bounds them for
// one person.
export const livePassLimit = 16

// The live call passes of one run, shared by every actor's gateway and the
// internal listener. A pass is bound to one function call: the function's
// name, the call ID, the product IDs the function declares, the call's
// deadline and the gateway that admitted it, which forwards the product calls
// made with it and owns the pass. A pass lives until its deadline or until
// the function host releases it, so work the function does after answering
// can still use it. A stream keeps its slots after swaps stop, until release
// or the call's bound.
export function createCallPasses({ limit = livePassLimit, perFunction = 64, total = 1024,
  serviceCallsPerPerson = { requestsPerMinute: 120, burst: 30 },
} = {}) {
  const bootId = newBootId()
  const passPrefix = 'rsp1_' + bootId + '_'
  const live = new Map()
  const chargedPeople = new Map()
  const { requestsPerMinute, burst } = serviceCallsPerPerson
  const chargePerson = person => {
    const now = performance.now()
    const tokensPerMs = requestsPerMinute / 60_000
    for (const [id, bucket] of chargedPeople) {
      if (bucket.tokens + (now - bucket.at) * tokensPerMs >= burst) chargedPeople.delete(id)
    }
    const bucket = chargedPeople.get(person) ?? { tokens: burst, at: now }
    bucket.tokens = Math.min(burst, bucket.tokens + (now - bucket.at) * tokensPerMs)
    bucket.at = now
    chargedPeople.set(person, bucket)
    if (bucket.tokens < 1) return Math.max(1, Math.ceil((1 - bucket.tokens) / tokensPerMs / 1000))
    bucket.tokens -= 1
    return undefined
  }
  const forgetExpired = () => {
    const now = performance.now()
    for (const [key, entry] of live) if (now >= entry.callBound) live.delete(key)
  }
  return {
    // The boot ID every pass of this run carries.
    bootId,
    // A new pass, or undefined when its owner already holds its limit.
    mint({ owner, person, functionName, callId, products, serviceProducts = [], declarationDigest,
      deadline, callBound = deadline, forward }) {
      if (typeof forward !== 'function') throw new TypeError('A call pass needs the gateway that forwards its calls.')
      forgetExpired()
      let held = 0
      let byFunction = 0
      for (const entry of live.values()) {
        if (entry.owner === owner) held += 1
        if (entry.functionName === functionName) byFunction += 1
      }
      if (held >= limit || byFunction >= perFunction || live.size >= total) return undefined
      let charged = false
      const chargeService = () => {
        if (person === undefined || charged) return undefined
        const retry = chargePerson(person)
        charged = retry === undefined
        return retry
      }
      const pass = passPrefix + randomBytes(32).toString('base64url')
      live.set(digest(pass), Object.freeze({ owner, functionName, callId, products: new Set(products),
        serviceProducts: new Set(serviceProducts), declarationDigest, deadline, callBound, forward, chargeService }))
      return pass
    },
    // The call a pass belongs to, while it lives and before its deadline.
    find(pass) {
      const key = digest(pass)
      const entry = live.get(key)
      if (entry === undefined) return undefined
      const now = performance.now()
      if (now >= entry.deadline) {
        if (now >= entry.callBound) live.delete(key)
        return undefined
      }
      return entry
    },
    end(pass) {
      live.delete(digest(pass))
    },
  }
}

// One product path segment as a product's own client sends it: URL path
// characters and percent-encoded bytes, never `.` or `..`, and no encoded
// slash, backslash, dot or percent sign. Its decoded form is UTF-8 with no
// slash or backslash, so the product reads the segments the listener checked
// and needs to normalise nothing.
const segmentCharacters = /^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%(?!2[EeFf5]|5[Cc])[0-9A-Fa-f]{2})+$/u

export function plainSegment(part) {
  if (!segmentCharacters.test(part) || part === '.' || part === '..') return false
  let decoded
  try {
    decoded = decodeURIComponent(part)
  } catch {
    return false
  }
  return decoded !== '.' && decoded !== '..' && !/[/\\]/u.test(decoded)
}

const sessionProblemType = 'https://id.registrystack.org/problems/registry-platform/session/'

// A refusal as the session service's pass check answers it: a marked problem
// with its code and no detail.
function refuse(response, status, kind, title, headers = {}) {
  response.writeHead(status, {
    ...headers, 'cache-control': 'no-store', connection: 'close', 'content-type': 'application/problem+json',
    'registry-session-answer': '1', 'x-content-type-options': 'nosniff',
  }).end(JSON.stringify({ type: sessionProblemType + kind, title, status, code: 'session.' + kind }))
}
const refused = response => refuse(response, 403, 'refused', 'Forbidden')

// The run's internal listener, on loopback and its own port, as the session
// service's pass door. A function's clients send their product calls here as
// `/products/<product>/<product path>` with `Authorization: Bearer <pass>`.
// It accepts a live pass, before its deadline, for one of the products its
// function declares, and the gateway that admitted the call forwards it with
// the actor's own credential for that product. `DELETE /registry-call-pass`
// frees the call even after swaps stop and answers 204 for any pass of the
// right shape, live or not. It answers a pass of the right shape that has
// ended `session.call-ended`, a pass of another run `session.restarted`, and
// anything else `session.refused`.
export async function startCallListener({ passes, foreign, port = 0, log: writeLog = message => console.error(message) }) {
  if (foreign !== undefined && typeof foreign !== 'function') throw new TypeError('A foreign pass forwarder must be a function.')
  const log = message => writeLog(singleLogLine(message))
  let host
  const server = createServer((request, response) => {
    const { headers, headersDistinct, url: rawTarget } = request
    const authorization = headersDistinct.authorization
    const [, pass, bootId] = (authorization?.length === 1 && passPattern.exec(authorization[0])) || []
    if (pass === undefined || headers.host !== host || headersDistinct.host?.length !== 1) {
      refused(response)
      return
    }
    if (bootId !== passes.bootId && foreign !== undefined) {
      foreign(request, response).catch(() => {
        log('A Session call pass could not be checked or forwarded.')
        if (!response.headersSent) refuse(response, 502, 'upstream-unavailable', 'Upstream unavailable')
        else response.destroy()
      })
      return
    }
    // A function host holds no cookie and selects no source profile.
    const forbiddenHeaders = headers.cookie !== undefined || headers['registry-source-profile'] !== undefined
    if (rawTarget === releasePath || rawTarget.startsWith(releasePath + '?')) {
      if (request.method !== 'DELETE' || rawTarget !== releasePath || forbiddenHeaders) {
        refused(response)
        return
      }
      if (bootId === passes.bootId) passes.end(pass)
      response.writeHead(204, { 'cache-control': 'no-store', connection: 'close', 'registry-session-answer': '1' }).end()
      return
    }
    if (bootId !== passes.bootId) {
      refuse(response, 503, 'restarted', 'Session restarted', { 'retry-after': '1' })
      return
    }
    const call = passes.find(pass)
    if (call === undefined) {
      refuse(response, 403, 'call-ended', 'Call ended')
      return
    }
    const [rawPath, ...search] = rawTarget.split('?')
    const [empty, prefix, product, ...rest] = rawPath.split('/')
    const authorityHeader = headersDistinct[functionDoorHeaders.authority]
    const authority = authorityHeader?.length === 1 ? authorityHeader[0] : undefined
    const allowed = authority === 'caller' ? call.products : authority === 'service' ? call.serviceProducts : undefined
    const refuseCall = () => {
      log('Function ' + call.functionName + ' call ' + call.callId + ': a call'
        + (prefix === 'products' && localId.test(product ?? '') ? ' to ' + product : '') + ' was refused.')
      refused(response)
    }
    if (forbiddenHeaders || empty !== ''
      || prefix !== 'products' || !product || rest.length === 0 || !rest.every(plainSegment)
      || allowed === undefined || (authority === 'service' && allowed.size === 0)) {
      return refuseCall()
    }
    const declarations = headersDistinct[functionDoorHeaders.declarationDigest]
    if (declarations?.length !== 1 || !/^[0-9a-f]{64}$/u.test(declarations[0]) || declarations[0] !== call.declarationDigest) {
      refuse(response, 409, 'declaration-mismatch', 'Declaration mismatch')
      return
    }
    // The bundle digest is audit metadata and does not govern the swap.
    if (!allowed.has(product)) return refuseCall()
    const retry = authority === 'service' ? call.chargeService() : undefined
    if (retry !== undefined) {
      refuse(response, 429, 'rate-limited', 'Too many requests', { 'retry-after': String(retry) })
      return
    }
    call.forward(request, response, product, '/' + rest.join('/'), search.join('?'), authority).catch(() => {
      log('Function ' + call.functionName + ' call ' + call.callId + ': a call to ' + product + ' could not complete.')
      if (!response.headersSent) refuse(response, 502, 'upstream-unavailable', 'Upstream unavailable')
      else response.destroy()
    })
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', resolve)
  })
  host = '127.0.0.1:' + server.address().port
  return {
    origin: 'http://' + host,
    close() {
      return new Promise((resolve, reject) => {
        server.close(error => error ? reject(error) : resolve())
        server.closeAllConnections()
      })
    },
  }
}
