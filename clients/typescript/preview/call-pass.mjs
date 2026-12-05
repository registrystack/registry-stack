import { createHash, randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { defaultFunctionTimeoutSeconds, localId, maxFunctionTimeoutSeconds } from './config.mjs'

// The headers the gateway sets on a call it admits to a function. A copy of
// `functionCallHeaders` in the client package's core.ts, which the preview
// tests hold this one equal to, because the published preview does not ship
// that file.
export const functionCallHeaders = Object.freeze({
  pass: 'registry-call-pass',
  id: 'registry-call-id',
  caller: 'registry-call-caller',
  deadline: 'registry-call-deadline',
  person: 'registry-call-person',
})

// One fact about a person: text of 1 to 1024 characters with no control
// character, as a function's binding reads it back.
const personFact = value => typeof value === 'string' && value.length >= 1 && value.length <= 1024
  && !/[\u0000-\u001f\u007f-\u009f]/u.test(value)

// The person header's value, as the session service sends it: base64url,
// without padding, of the JSON object `{"iss", "sub", "signIn"}` naming the
// issuer, the subject and the sign-in kind of the person behind the gateway.
// It refuses facts a function could not read back.
export function callPersonHeader(person) {
  const keys = typeof person === 'object' && person !== null && !Array.isArray(person) ? Object.keys(person) : undefined
  if (keys === undefined || keys.some(key => !['subject', 'issuer', 'signInKind'].includes(key))
    || !personFact(person.subject) || !personFact(person.issuer) || !personFact(person.signInKind)) {
    throw new Error('The preview person needs a subject, an issuer and a sign-in kind.')
  }
  return Buffer.from(JSON.stringify({ iss: person.issuer, sub: person.subject, signIn: person.signInKind }))
    .toString('base64url')
}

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

// A pass, as the session service mints one: `rcp_` and 32 random bytes in
// base64url, so a scanner recognises one that leaked.
const passPrefix = 'rcp_'
const passPattern = /^Bearer (rcp_[A-Za-z0-9_-]{43})$/u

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
// can still use it.
export function createCallPasses({ limit = livePassLimit } = {}) {
  const live = new Map()
  const forgetExpired = () => {
    const now = performance.now()
    for (const [key, entry] of live) if (now >= entry.deadline) live.delete(key)
  }
  return {
    // A new pass, or undefined when its owner already holds its limit.
    mint({ owner, functionName, callId, products, deadline, forward }) {
      if (typeof forward !== 'function') throw new TypeError('A call pass needs the gateway that forwards its calls.')
      forgetExpired()
      let held = 0
      for (const entry of live.values()) if (entry.owner === owner) held += 1
      if (held >= limit) return undefined
      const pass = passPrefix + randomBytes(32).toString('base64url')
      live.set(digest(pass), Object.freeze({ owner, functionName, callId, products: new Set(products), deadline, forward }))
      return pass
    },
    // The call a pass belongs to, while it lives and before its deadline.
    find(pass) {
      const key = digest(pass)
      const entry = live.get(key)
      if (entry === undefined) return undefined
      if (performance.now() >= entry.deadline) {
        live.delete(key)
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

function plainSegment(part) {
  if (!segmentCharacters.test(part) || part === '.' || part === '..') return false
  let decoded
  try {
    decoded = decodeURIComponent(part)
  } catch {
    return false
  }
  return decoded !== '.' && decoded !== '..' && !/[/\\]/u.test(decoded)
}

function refuse(response, status) {
  response.writeHead(status, { 'cache-control': 'no-store', connection: 'close', 'content-length': '0' }).end()
}

// The run's internal listener, on loopback and its own port. A function's
// clients send their product calls here as
// `/registry/<product>/<product path>` with `Authorization: Bearer <pass>`.
// It accepts a live pass, before its deadline, for one of the products its
// function declares, and the gateway that admitted the call forwards it with
// the actor's own credential for that product. `DELETE /registry-call-pass`
// with the pass releases it before its deadline. It refuses anything else with a plain 401
// (no live pass) or 403, and no detail.
export async function startCallListener({ passes, port = 0, log = message => console.error(message) }) {
  let host
  const server = createServer((request, response) => {
    const { headers, headersDistinct, url: rawTarget } = request
    const authorization = headersDistinct.authorization
    const pass = authorization?.length === 1 ? passPattern.exec(authorization[0])?.[1] : undefined
    const call = pass === undefined ? undefined : passes.find(pass)
    if (call === undefined) {
      refuse(response, 401)
      return
    }
    const [rawPath, ...search] = rawTarget.split('?')
    if (rawTarget === releasePath && request.method === 'DELETE' && headers.host === host) {
      passes.end(pass)
      response.writeHead(204, { 'cache-control': 'no-store', connection: 'close' }).end()
      return
    }
    const [empty, prefix, product, ...rest] = rawPath.split('/')
    if (headers.host !== host || headersDistinct.host?.length !== 1 || empty !== '' || prefix !== 'registry'
      || !call.products.has(product) || rest.length === 0 || !rest.every(plainSegment)) {
      log('Function ' + call.functionName + ' call ' + call.callId + ': a call'
        + (prefix === 'registry' && localId.test(product ?? '') ? ' to ' + product : '') + ' was refused.')
      refuse(response, 403)
      return
    }
    call.forward(request, response, product, '/' + rest.join('/'), search.join('?')).catch(() => {
      log('Function ' + call.functionName + ' call ' + call.callId + ': a call to ' + product + ' could not complete.')
      if (!response.headersSent) refuse(response, 502)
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
