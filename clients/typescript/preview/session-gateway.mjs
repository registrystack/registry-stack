import { request as sendHttp } from 'node:http'
import { callTraceparent, newCallId, releasePath } from './call-pass.mjs'

const defaultMaximumResponseBytes = 4 * 1024 * 1024
const sessionProblemType = 'https://id.registrystack.org/problems/registry-platform/session/'
const sessionStatusHeader = 'registry-session-status'
const removalHeader = 'x-envoy-auth-headers-to-remove'

const callContextHeaders = ['registry-acting-for', 'registry-acting-for-actor', 'txn-token']
const callContextAllowHeaders = new Set(['txn-token', 'registry-acting-for'])

const checkRequestHeaders = new Set([
  'cookie', 'origin', 'sec-fetch-site', 'registry-client', 'registry-source-profile', ...callContextHeaders,
])
const passRequestHeaders = new Set([
  'authorization', 'registry-function-authority', 'registry-declaration-digest', 'registry-bundle-digest',
  'registry-function-status', 'cookie', 'registry-source-profile', ...callContextHeaders,
])
const releaseRequestHeaders = new Set([
  ...passRequestHeaders, 'registry-function-product-refused', 'registry-function-answer-ended',
])
const reviewRequestHeaders = new Set(['authorization', ...callContextHeaders])
// The provider's Standard Webhooks headers, the only request headers the
// webhook check sends beside the provider's exact bytes.
const webhookRequestHeaders = new Set(['webhook-id', 'webhook-timestamp', 'webhook-signature'])
const publicRequestHeaders = new Set([
  'accept', 'content-type', 'cookie', 'origin', 'sec-fetch-site', 'registry-client',
])
const checkAllowHeaders = new Set([
  'authorization', 'registry-call-pass', 'registry-call-id', 'registry-call-timeout', 'registry-call-caller',
  'registry-call-acting-for', 'traceparent',
  ...callContextAllowHeaders,
])
// Only the webhook check sets the delivery's call key and webhook context.
const webhookAllowHeaders = new Set([
  ...checkAllowHeaders, 'registry-call-key', 'registry-call-webhook-event', 'registry-call-webhook-received-at',
])
const passAllowHeaders = new Set(['authorization', 'traceparent', ...callContextAllowHeaders])
const reviewAllowHeaders = new Set(['authorization'])
const deniedResponseHeaders = new Set([
  'cache-control', 'content-type', 'location', 'retry-after', 'registry-session-answer', 'registry-call-id',
])
const hopByHopHeaders = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer',
  'transfer-encoding', 'upgrade',
])
const legacySessionCookies = new Set([
  '__host-registry-session', 'registry-session', '__host-registry-signin', 'registry-signin',
])
const namespacedSessionCookie = /^(?:__host-)?registry-(?:session|signin)-[0-9a-f]{32}$/u
const browserIssuerCookie = /^(?:__secure-)?rstack_dev_session_[0-9a-f]{32}$/u
const callPass = /^rsp1_[a-z2-7]{8}_[A-Za-z0-9_-]{43}$/u
const callPassHeader = 'registry-call-pass'
const callTimeoutHeader = 'registry-call-timeout'
const maximumFirstByteMilliseconds = 60_000
// A function no page calls may run up to 900 seconds for its webhook caller.
const maximumWebhookMilliseconds = 900_000
const headerName = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u
const localId = /^[a-z][a-z0-9_-]{0,63}$/u

class SessionRequestTimeout extends Error {}

function loopbackOrigin(value, label) {
  const url = typeof value === 'string' ? URL.parse(value) : null
  if (url?.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.origin !== value
    || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new TypeError(label + ' must be an exact IPv4 loopback HTTP origin with an explicit port.')
  }
  return Object.freeze({ hostname: '127.0.0.1', port: Number(url.port), origin: url.origin })
}

function boundedInteger(value, minimum, maximum, label) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new TypeError(label + ' is outside its supported bound.')
  }
  return value
}

function rawTarget(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 8192 || !value.startsWith('/')
    || value.startsWith('//') || value.includes('#') || !value.split('').every(character => {
      const code = character.charCodeAt(0)
      return code >= 0x21 && code <= 0x7e
    })) {
    throw new TypeError('Session target must be an absolute raw path and optional query.')
  }
  return value
}

function methodToken(value) {
  if (typeof value !== 'string' || !/^[A-Z]+$/u.test(value)) throw new TypeError('Session method must be an HTTP method token.')
  return value
}

function inputHeaders(request) {
  if (!(request?.headers instanceof Headers)) throw new TypeError('Session request headers must be a Headers object.')
  return new Headers(request.headers)
}

function selectedHeaders(headers, allowed) {
  const selected = Object.create(null)
  for (const [name, value] of headers) if (allowed.has(name)) selected[name] = value
  return selected
}

function responseHeaders(rawHeaders) {
  const headers = new Headers()
  for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
    const name = rawHeaders[index].toLowerCase()
    if (!hopByHopHeaders.has(name)) headers.append(name, rawHeaders[index + 1])
  }
  return headers
}

function responseBodyAllowed(method, status) {
  return method !== 'HEAD' && status !== 204 && status !== 205 && status !== 304
}

function localRequest(endpoint, request, timeoutMilliseconds, maximumResponseBytes) {
  const tracker = globalThis[Symbol.for('@registrystack/client/functions/dispatch')]
  if (tracker === undefined) return sendLocalRequest(endpoint, request, timeoutMilliseconds, maximumResponseBytes)
  // Checks, public Session routes and pass releases are gateway-owned traffic.
  const traceparent = callTraceparent(newCallId())
  const headers = { ...request.headers, traceparent }
  return tracker.sendOwned(traceparent,
    () => sendLocalRequest(endpoint, { ...request, headers }, timeoutMilliseconds, maximumResponseBytes))
}

function sendLocalRequest(endpoint, { method, target, headers, body }, timeoutMilliseconds, maximumResponseBytes) {
  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (action, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      action(value)
    }
    const outgoing = sendHttp({
      hostname: endpoint.hostname,
      port: endpoint.port,
      method,
      path: target,
      headers,
      agent: false,
    }, incoming => {
      const chunks = []
      let length = 0
      incoming.on('data', chunk => {
        length += chunk.length
        if (length > maximumResponseBytes) {
          incoming.destroy(new Error('Session answer exceeded its size limit.'))
          return
        }
        chunks.push(chunk)
      })
      incoming.once('error', error => finish(reject, error))
      incoming.once('end', () => finish(resolve, {
        status: incoming.statusCode ?? 502,
        headers: responseHeaders(incoming.rawHeaders),
        body: Buffer.concat(chunks, length),
      }))
    })
    outgoing.once('error', error => finish(reject, error))
    const timer = setTimeout(() => outgoing.destroy(new SessionRequestTimeout('Session request timed out.')), timeoutMilliseconds)
    if (body === undefined || body === null) outgoing.end()
    else outgoing.end(body)
  })
}

function makeResponse(method, status, headers, body) {
  const responseBody = responseBodyAllowed(method, status) ? body : null
  return new Response(responseBody, { status, headers })
}

function sessionProblem(kind, title, status) {
  return new Response(JSON.stringify({
    type: sessionProblemType + kind, title, status, code: 'session.' + kind,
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
  return { kind: 'answer', response: sessionProblem('unavailable', 'Session service unavailable', 503) }
}

function refused() {
  return { kind: 'answer', response: sessionProblem('refused', 'Forbidden', 403) }
}

// The caller's own deadline ended the Session request, or left it no time to start.
function expired() {
  return { kind: 'expired' }
}

function denial(method, upstream) {
  const carried = upstream.status === 424 ? upstream.headers.get(sessionStatusHeader) : null
  const status = carried === '503' || carried === '504' ? Number(carried) : upstream.status
  const headers = new Headers()
  for (const [name, value] of upstream.headers) if (deniedResponseHeaders.has(name)) headers.append(name, value)
  return { kind: 'answer', response: makeResponse(method, status, headers, upstream.body) }
}

function removals(headers) {
  const value = headers.get(removalHeader)
  if (value === null) return undefined
  const names = value.split(',').map(name => name.trim().toLowerCase())
  if (!names.length || names.some(name => !headerName.test(name))) return undefined
  return names
}

function allowed(original, upstream, additions) {
  const remove = removals(upstream.headers)
  if (remove === undefined) {
    const trustedPass = additions.has('registry-call-pass') ? upstream.headers.get('registry-call-pass') : null
    return {
      ...unavailable(),
      ...(typeof trustedPass === 'string' && callPass.test(trustedPass) ? { pass: trustedPass } : {}),
    }
  }
  const headers = new Headers(original)
  headers.delete(removalHeader)
  headers.delete('authorization')
  headers.delete('traceparent')
  for (const name of callContextHeaders) headers.delete(name)
  for (const name of [...headers.keys()]) if (name.startsWith('registry-call-')) headers.delete(name)
  for (const name of remove) headers.delete(name)
  // Only a module or product-swap allow (carrying a bearer and no function
  // admission headers) may supply call context headers, and explicit removal
  // still wins over a conflicting context addition.
  const maySupplyContext = upstream.headers.has('authorization')
    && ![...upstream.headers.keys()].some(name => name.startsWith('registry-call-'))
  for (const [name, value] of upstream.headers) {
    if (!additions.has(name)) continue
    if (callContextAllowHeaders.has(name) && (!maySupplyContext || remove.includes(name))) continue
    headers.set(name, value)
  }
  return { kind: 'allow', headers }
}

function cookieName(value) {
  const equals = value.indexOf('=')
  return (equals === -1 ? value : value.slice(0, equals)).trim().toLowerCase()
}

function isSessionCookie(name) {
  return legacySessionCookies.has(name) || namespacedSessionCookie.test(name)
}

function isPrivateBrowserCookie(name) {
  return isSessionCookie(name) || browserIssuerCookie.test(name)
}

function stripRequestSessionCookies(headers) {
  const filtered = new Headers(headers)
  const cookie = filtered.get('cookie')
  if (cookie === null) return filtered
  const kept = cookie.split(';').map(pair => pair.trim()).filter(pair => pair && !isPrivateBrowserCookie(cookieName(pair)))
  if (kept.length) filtered.set('cookie', kept.join('; '))
  else filtered.delete('cookie')
  return filtered
}

function stripResponseSessionCookies(headers) {
  const filtered = new Headers()
  for (const [name, value] of headers) if (name !== 'set-cookie') filtered.append(name, value)
  for (const cookie of headers.getSetCookie()) if (!isPrivateBrowserCookie(cookieName(cookie))) filtered.append('set-cookie', cookie)
  return filtered
}

// Only inspect bearers returned by a successful Session decision. The
// destination product independently verifies the signature.
function checkedBearerClaims(headers) {
  if (!(headers instanceof Headers)) return undefined
  const value = headers.get('authorization')
  const payload = typeof value === 'string'
    ? /^Bearer [A-Za-z0-9_-]{1,8192}\.([A-Za-z0-9_-]{1,8192})\.[A-Za-z0-9_-]{1,8192}$/u.exec(value)?.[1]
    : undefined
  if (payload === undefined) return undefined
  try {
    return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
  } catch {
    return undefined
  }
}

export function createSessionGateway({
  checkOrigin,
  passCheckOrigin,
  webhookCheckOrigin,
  reviewCheckOrigin,
  publicOrigin,
  actorProfiles = {},
  products = {},
  serviceProducts = {},
  callerActors = [],
  sessionCookieNames = [],
  timeoutMilliseconds = 3000,
  maximumResponseBytes = defaultMaximumResponseBytes,
}) {
  const checkEndpoint = loopbackOrigin(checkOrigin, 'checkOrigin')
  const passEndpoint = passCheckOrigin === undefined ? undefined : loopbackOrigin(passCheckOrigin, 'passCheckOrigin')
  const webhookEndpoint = webhookCheckOrigin === undefined ? undefined : loopbackOrigin(webhookCheckOrigin, 'webhookCheckOrigin')
  const reviewEndpoint = reviewCheckOrigin === undefined ? undefined : loopbackOrigin(reviewCheckOrigin, 'reviewCheckOrigin')
  const publicEndpoint = loopbackOrigin(publicOrigin, 'publicOrigin')
  boundedInteger(timeoutMilliseconds, 1, 15_000, 'timeoutMilliseconds')
  boundedInteger(maximumResponseBytes, 1, defaultMaximumResponseBytes, 'maximumResponseBytes')
  if (!Array.isArray(sessionCookieNames) || sessionCookieNames.some(name => typeof name !== 'string' || !isSessionCookie(name.toLowerCase()))) {
    throw new TypeError('sessionCookieNames must contain only fixed or run-namespaced Session cookie names.')
  }
  const profilesObject = typeof actorProfiles === 'object' && actorProfiles !== null && !Array.isArray(actorProfiles)
  const profiles = profilesObject ? Object.entries(actorProfiles) : []
  if (!profilesObject || profiles.some(([actor, profile]) => !localId.test(actor)
    || (profile !== null && (typeof profile !== 'string' || !localId.test(profile))))) {
    throw new TypeError('actorProfiles must map local actor aliases to BReg access profiles or no grant.')
  }
  const profileByActor = new Map(profiles)
  const actorByCaller = new Map(callerActors.map(([kind, issuer, subject, actor]) => [JSON.stringify([kind, issuer, subject]), actor]))
  const actorBySessionCaller = new Map()
  for (const [kind, , subject, actor] of callerActors) {
    const key = JSON.stringify([kind, subject])
    actorBySessionCaller.set(key, actorBySessionCaller.has(key) && actorBySessionCaller.get(key) !== actor ? null : actor)
  }
  const productsObject = typeof products === 'object' && products !== null && !Array.isArray(products)
  const productEntries = productsObject ? Object.entries(products) : []
  if (!productsObject || productEntries.some(([id, product]) => !localId.test(id) || typeof product !== 'object' || product === null
    || Array.isArray(product) || loopbackOrigin(product.origin, 'products.' + id + '.origin') === undefined
    || typeof product.actorProfiles !== 'object' || product.actorProfiles === null || Array.isArray(product.actorProfiles)
    || Object.entries(product.actorProfiles).some(([actor, profile]) => !localId.test(actor)
      || (profile !== null && (typeof profile !== 'string' || !localId.test(profile)))))) {
    throw new TypeError('products must map runtime product IDs to loopback origins and actor profiles.')
  }
  const profilesByProduct = new Map(productEntries.map(([id, product]) => [id, new Map(Object.entries(product.actorProfiles))]))
  const serviceProfiles = new Map(Object.entries(serviceProducts)
    .map(([reference, product]) => [reference, new Map(Object.entries(product.clientProfiles))]))
  const passDeadlines = new Map()

  function forgetPass(pass, expected) {
    const entry = passDeadlines.get(pass)
    if (entry === undefined || (expected !== undefined && entry !== expected)) return
    passDeadlines.delete(pass)
    clearTimeout(entry.timer)
  }

  function rememberPass(headers, deadline = Infinity, maximum = maximumFirstByteMilliseconds) {
    const pass = headers.get(callPassHeader)
    const callId = headers.get('registry-call-id')
    const rawTimeout = headers.get(callTimeoutHeader)
    const traceparent = headers.get('traceparent')
    const remaining = /^[1-9][0-9]{0,5}$/u.test(rawTimeout ?? '') ? Number(rawTimeout) : NaN
    if (!callPass.test(pass ?? '') || !Number.isSafeInteger(remaining)
      || remaining < 1 || remaining > maximum
      || !/^[0-9a-f]{32}$/u.test(callId ?? '')
      || !/^00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}$/u.test(traceparent ?? '')) return
    setPassDeadline(pass, callId, Math.min(performance.now() + remaining, deadline))
  }

  function setPassDeadline(pass, callId, deadline) {
    forgetPass(pass)
    const entry = { deadline, callId }
    entry.timer = setTimeout(() => forgetPass(pass, entry), Math.max(0, Math.ceil(deadline - performance.now())))
    entry.timer.unref()
    passDeadlines.set(pass, entry)
  }

  function presentedPass(request) {
    try {
      const authorization = inputHeaders(request).get('authorization')
      const pass = typeof authorization === 'string' && authorization.startsWith('Bearer ')
        ? authorization.slice('Bearer '.length) : undefined
      return callPass.test(pass ?? '') ? pass : undefined
    } catch {
      return undefined
    }
  }

  // A request waits at most the fixed cap, and no longer than a caller's
  // deadline (a performance.now() time) when that comes first.
  function requestBudget(deadline) {
    if (deadline === undefined) return { milliseconds: timeoutMilliseconds, bound: false }
    if (typeof deadline !== 'number' || Number.isNaN(deadline)) throw new TypeError('A Session deadline must be a performance.now() time.')
    const left = Math.ceil(deadline - performance.now())
    return { milliseconds: Math.min(timeoutMilliseconds, left), bound: left <= timeoutMilliseconds }
  }

  async function door(request, endpoint, prefix, sent, additions, deadline, body) {
    let method
    let target
    let original
    let budget
    try {
      if (endpoint === undefined) return unavailable()
      method = methodToken(request?.method)
      target = rawTarget(request?.target)
      original = inputHeaders(request)
      budget = requestBudget(deadline)
      if (budget.milliseconds < 1) return expired()
      const upstream = await localRequest(endpoint, {
        method,
        target: prefix + target,
        headers: selectedHeaders(original, sent),
        body,
      }, budget.milliseconds, maximumResponseBytes)
      if (upstream.status === 200) return allowed(original, upstream, additions)
      return denial(method, upstream)
    } catch (error) {
      return error instanceof SessionRequestTimeout && budget?.bound ? expired() : unavailable()
    }
  }

  function accessActor(headers, productId) {
    const actor = checkedBearerClaims(headers)?.rstack_dev_actor
    const productProfiles = productId === undefined ? profileByActor : profilesByProduct.get(productId)
    if (typeof actor !== 'string' || !productProfiles?.has(actor)) return undefined
    return { actor, profile: productProfiles.get(actor) }
  }

  function accessService(headers, reference) {
    const claims = checkedBearerClaims(headers)
    if (!claims || typeof claims !== 'object' || Array.isArray(claims)) return undefined
    const client = claims.azp ?? claims.client_id
    if (typeof client !== 'string' || (Object.hasOwn(claims, 'azp') && claims.azp !== client)
      || (Object.hasOwn(claims, 'client_id') && claims.client_id !== client)) return undefined
    const profiles = serviceProfiles.get(reference)
    return profiles?.has(client) ? { profile: profiles.get(client) } : undefined
  }

  // Answers a Response, or expired() when the caller's deadline ended the request.
  async function publicAnswer(request, deadline) {
    let method
    let budget
    try {
      method = methodToken(request?.method)
      const target = rawTarget(request?.target)
      const headers = inputHeaders(request)
      budget = requestBudget(deadline)
      if (budget.milliseconds < 1) return expired()
      const upstream = await localRequest(publicEndpoint, {
        method,
        target,
        headers: selectedHeaders(headers, publicRequestHeaders),
        body: request.body,
      }, budget.milliseconds, maximumResponseBytes)
      upstream.headers.delete(sessionStatusHeader)
      upstream.headers.delete(removalHeader)
      return makeResponse(method, upstream.status, upstream.headers, upstream.body)
    } catch (error) {
      return error instanceof SessionRequestTimeout && budget?.bound ? expired() : unavailable().response
    }
  }

  function publicRequest(request) {
    return publicAnswer(request)
  }

  // The page deadline bounds Session admission and the checked first-byte budget.
  async function check(request, { deadline } = {}) {
    const result = await door(request, checkEndpoint, '/check', checkRequestHeaders, checkAllowHeaders, deadline)
    if (result.kind === 'allow') rememberPass(result.headers, deadline)
    return result
  }

  // Session alone verifies a webhook delivery, from the provider's exact
  // buffered bytes. The ordinary check stays bodyless.
  async function webhookCheck(request, { deadline } = {}) {
    if (!(request?.body instanceof Uint8Array)) return unavailable()
    const result = await door(request, webhookEndpoint, '/webhook', webhookRequestHeaders, webhookAllowHeaders, deadline,
      request.body)
    if (result.kind === 'allow') rememberPass(result.headers, deadline, maximumWebhookMilliseconds)
    return result
  }

  async function passCheck(request) {
    const pass = presentedPass(request)
    const release = request?.method === 'DELETE' && request?.target === releasePath
    const result = await door(request, passEndpoint, '/pass', release ? releaseRequestHeaders : passRequestHeaders, passAllowHeaders)
    if (result.kind === 'answer') {
      if (release && result.response.status === 204 && pass !== undefined) forgetPass(pass)
      return result
    }
    const entry = pass === undefined ? undefined : passDeadlines.get(pass)
    const remaining = entry === undefined ? NaN : Math.floor(entry.deadline - performance.now())
    if (!Number.isSafeInteger(remaining) || remaining < 1) {
      if (pass !== undefined) forgetPass(pass, entry)
      return unavailable()
    }
    result.headers.set(callTimeoutHeader, String(remaining))
    result.headers.set('registry-call-id', entry.callId)
    return result
  }

  return Object.freeze({
    check,
    checkAs(prefix, request, options) {
      return check({ ...request, target: prefix }, options)
    },
    passCheck,
    webhookCheck,
    extendStreamPass(pass, firstByteDeadline, extraMilliseconds) {
      const entry = passDeadlines.get(pass)
      if (entry !== undefined) {
        setPassDeadline(pass, entry.callId, Math.min(entry.deadline, firstByteDeadline) + extraMilliseconds)
      }
    },
    reviewCheck(request) {
      let headers
      try {
        headers = selectedHeaders(inputHeaders(request), reviewRequestHeaders)
      } catch {
        return Promise.resolve(unavailable())
      }
      return door({ ...request, headers: new Headers(headers) }, reviewEndpoint, '/review', reviewRequestHeaders, reviewAllowHeaders)
    },
    async release(pass, status) {
      if (typeof pass !== 'string' || !callPass.test(pass)
        || !Number.isSafeInteger(status) || status < 100 || status > 599) return false
      const result = await door({
        method: 'DELETE',
        target: '/registry-call-pass',
        headers: new Headers({
          authorization: 'Bearer ' + pass,
          'registry-function-status': String(status),
        }),
      }, passEndpoint, '/pass', passRequestHeaders, passAllowHeaders)
      const released = result.kind === 'answer' && result.response.status === 204
      if (released) forgetPass(pass)
      return released
    },
    public: publicRequest,
    async actor(request, declaredActors, routesOrOptions, options = {}) {
      const moduleRoutes = Array.isArray(routesOrOptions) ? routesOrOptions : undefined
      const { deadline } = moduleRoutes === undefined ? (routesOrOptions ?? options) : options
      if (!(declaredActors instanceof Set) || [...declaredActors].some(actor => typeof actor !== 'string')) return refused()
      let headers
      try {
        headers = inputHeaders(request)
      } catch {
        return refused()
      }
      const meHeaders = new Headers()
      const cookie = headers.get('cookie')
      if (cookie !== null) meHeaders.set('cookie', cookie)
      const response = await publicAnswer({ method: 'GET', target: '/session/me', headers: meHeaders }, deadline)
      if (response.kind === 'expired') return response
      if (response.status !== 200) return { kind: 'answer', response }
      try {
        const value = await response.json()
        let actor = value?.claims?.rstack_dev_actor
        if (moduleRoutes !== undefined) {
          const kind = value?.signIn
          const subject = value?.claims?.sub
          if (typeof kind === 'string' && typeof subject === 'string') {
            // The checked sign-in kind and pairwise subject bind service-only
            // callers even when that kind reaches no product module.
            actor = actorBySessionCaller.get(JSON.stringify([kind, subject]))
          } else {
            // An authored who-am-I projection can omit the subject and the
            // development actor. Ask the private check door for the bearer of
            // a module that already admits this sign-in. Do not call the product.
            const module = typeof kind === 'string' && moduleRoutes
              .find(route => route.signIns == null || route.signIns.includes(kind))
            if (!module) return refused()
            meHeaders.set('registry-client', 'page')
            const checked = await door({ method: 'GET', target: module.prefix, headers: meHeaders },
              checkEndpoint, '/check', checkRequestHeaders, checkAllowHeaders, deadline)
            if (checked.kind === 'answer' || checked.kind === 'expired') return checked
            actor = accessActor(checked.headers, module.product)?.actor
          }
        }
        if (typeof actor === 'string' && /^[a-z][a-z0-9_-]{0,63}$/u.test(actor) && declaredActors.has(actor)) {
          const profile = profileByActor.get(actor)
          return { kind: 'actor', actor, ...(profile === undefined ? {} : { profile }) }
        }
      } catch {
        // A malformed success from the fixed Session listener grants nothing.
      }
      return refused()
    },
    stripRequestSessionCookies,
    stripResponseSessionCookies,
    accessActor,
    accessService,
    callActor(headers) {
      const value = headers.get('registry-call-caller')
      if (value === null || !/^[A-Za-z0-9_-]{1,16384}$/u.test(value)) return undefined
      try {
        const caller = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
        if (caller.kind !== 'person' || caller.via !== 'page') return undefined
        const { signInKind, issuer, subject } = caller.person
        return actorByCaller.get(JSON.stringify([signInKind, issuer, subject]))
      } catch {
        return undefined
      }
    },
  })
}
