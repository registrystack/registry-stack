import { createHash, timingSafeEqual } from 'node:crypto'
import { serve } from 'srvx/node'
import { defaultFunctionBodyBytes } from './config.mjs'
import {
  functionCallHeaders, functionTimeoutFor, publicCallerHeader,
} from './call-pass.mjs'

export const maxRequestBodySize = defaultFunctionBodyBytes
export const previewMachineHeader = 'x-registry-preview-machine'
export const previewCallerHeader = 'x-registry-preview-caller'
export const previewGenerationHeader = 'x-registry-preview-generation'
export const previewNotStartedHeader = 'registry-call-preview-not-started'

const hostKeyPattern = /^[A-Za-z0-9_-]{32,256}$/u

const keyDigest = value => createHash('sha256').update(value).digest()

// Compares fixed-size digests, so the time taken does not depend on the
// presented value's length or on where it differs from the key.
function same(value, expected) {
  return timingSafeEqual(keyDigest(value ?? ''), expected)
}

// The gateway presents the host key with its private handoff.
export function functionHostAuthorizer(key) {
  if (typeof key !== 'string' || !hostKeyPattern.test(key)) {
    throw new TypeError('The function host needs a run host key.')
  }
  const relayed = keyDigest(key)
  return request => same(request.headers.get('x-registry-preview-function'), relayed) && 'gateway'
}

// The handler's answer, or 504 once the call's deadline passes. The handler
// keeps running in this process, and its later answer is dropped.
async function answerInTime(answer, timeoutMs, onLate) {
  let timer
  const late = new Promise(resolve => { timer = setTimeout(resolve, timeoutMs, null) })
  try {
    const result = await Promise.race([answer, late])
    if (result !== null) return result
    onLate()
    return new Response('Function timed out', { status: 504 })
  } finally {
    clearTimeout(timer)
  }
}

// The origin a page called the gateway on, which the gateway names in its own
// header, or undefined.
function publicOrigin(value) {
  const url = value === null ? null : URL.parse(value)
  return url !== null && ['http:', 'https:'].includes(url.protocol) && url.origin === value ? value : undefined
}

function serviceCallerKey(value) {
  if (value === null || !/^[A-Za-z0-9_-]{1,16384}$/u.test(value)) return undefined
  try {
    const caller = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
    if (caller?.kind === 'service' && typeof caller.clientId === 'string' && caller.clientId.length > 0
      && caller.clientId.length <= 1024 && !/[\u0000-\u001f\u007f-\u009f]/u.test(caller.clientId)) return 'service:' + caller.clientId
  } catch {
    return undefined
  }
  return undefined
}

// A delivery Session's webhook check admitted names a webhook service caller.
function webhookCaller(value) {
  if (value === null || !/^[A-Za-z0-9_-]{1,16384}$/u.test(value)) return false
  try {
    const caller = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
    return caller?.kind === 'service' && caller.via === 'webhook'
  } catch {
    return false
  }
}

function releaseAfterAnswer(answer, release) {
  if (answer.body === null) {
    release()
    return answer
  }
  const reader = answer.body.getReader()
  let cancelled = false
  const body = new ReadableStream({
    async pull(controller) {
      let next
      try {
        next = await reader.read()
      } catch (error) {
        if (!cancelled) {
          release()
          controller.error(error)
        }
        return
      }
      if (cancelled) return
      if (next.done) {
        release()
        controller.close()
      } else {
        controller.enqueue(next.value)
      }
    },
    cancel(reason) {
      cancelled = true
      release()
      return reader.cancel(reason)
    },
  })
  return new Response(body, { status: answer.status, statusText: answer.statusText, headers: answer.headers })
}

export async function startFunctionHost(handlers, {
  authorize, machineOnly, machineFunctions, generations, port = 0, functionTimeouts, functionLimits, log = message => console.error(message),
}) {
  const timeoutFor = functionTimeoutFor(functionTimeouts)
  if (typeof authorize !== 'function') throw new TypeError('The private function host requires an authorization check.')
  if (!(machineOnly instanceof Set)) throw new TypeError('The private function host requires a machine-only function set.')
  if (!(machineFunctions instanceof Set)) {
    throw new TypeError('The private function host requires the set of functions machines may call.')
  }
  const active = new Map()
  const server = serve({
    hostname: '127.0.0.1',
    port,
    silent: true,
    gracefulShutdown: false,
    ...(functionLimits === undefined && !generations ? { maxRequestBodySize } : {}),
    error(error) {
      if (error?.code === 'ERR_BODY_TOO_LARGE') return new Response('Payload Too Large', { status: 413 })
      log('A preview function could not complete its request.')
      return new Response('Function unavailable', { status: 500 })
    },
    async fetch(request) {
      const path = new URL(request.url).pathname
      // A function serves its own path and any path below it, with any method.
      const name = /^\/functions\/([a-z][a-z0-9_-]{0,63})(?:\/|$)/u.exec(path)?.[1]
      const caller = authorize(request)
      const generationHeader = request.headers.get(previewGenerationHeader)
      const generation = generations && (caller === 'gateway' && generationHeader !== null
        ? generations.get(Number(generationHeader)) : generations.current())
      const handler = (generations ? generation?.handlers : handlers)?.get(name)
      if (!handler) return new Response('Not Found', { status: 404 })
      if (caller !== 'gateway') {
        return new Response('Caller required', { status: 401 })
      }
      const machine = request.headers.get(previewMachineHeader) === '1'
      // The gateway relays a webhook delivery only to a function with a
      // webhook caller, whatever its other callers.
      const webhook = !machine && webhookCaller(request.headers.get(functionCallHeaders.caller))
      if (machine ? !(generation?.machineFunctions ?? machineFunctions).has(name)
        : webhook ? !(generation?.policy.webhookFunctions ?? new Set()).has(name)
          : (generation?.policy.machineOnlyFunctions ?? machineOnly).has(name)) {
        return new Response('Not Found', { status: 404 })
      }
      const { headers } = request
      const origin = publicOrigin(headers.get('x-registry-preview-origin'))
      headers.delete('x-registry-preview-function')
      headers.delete('x-registry-preview-origin')
      headers.delete(previewMachineHeader)
      headers.delete(previewGenerationHeader)
      let callerKey = headers.get(previewCallerHeader)
      headers.delete(previewCallerHeader)
      headers.delete('authorization')
      headers.delete('registry-function-outcome')
      if (machine || webhook) {
        callerKey = serviceCallerKey(headers.get(functionCallHeaders.caller))
        if (callerKey === undefined) return new Response('Caller required', { status: 401 })
      }
      const publicCall = !machine && headers.get(functionCallHeaders.caller) === publicCallerHeader
      // The handler sees the call's public URL: the page's origin, when the
      // gateway names it, and the function's public path. A webhook's path
      // never carries its token.
      const url = new URL(request.url)
      const below = url.pathname.slice(('/functions/' + name).length)
      const route = webhook ? '/api/webhooks/functions/' : '/api/functions/'
      const publicRequest = new Request((origin ?? url.origin) + route + name + below + url.search, {
        method: request.method, headers, body: request.body, duplex: 'half', signal: request.signal,
      })
      const call = 'Function ' + name + ' call ' + headers.get(functionCallHeaders.id)
      const logCall = message => { if (!publicCall) log(call + message) }
      if (typeof handler !== 'function') {
        const { concurrency, bodyBytes } = (generation?.functionLimits ?? functionLimits)[name]
        const scope = active.get(name) ?? { total: 0, callers: new Map() }
        const count = scope.callers.get(callerKey) ?? 0
        if (count >= concurrency.perCaller || scope.total >= concurrency.total) {
          const answer = handler.notStarted(publicRequest)
          const headers = new Headers(answer.headers)
          headers.set(previewNotStartedHeader, '1')
          return new Response(answer.body, { status: answer.status, headers })
        }
        active.set(name, scope)
        scope.total++
        scope.callers.set(callerKey, count + 1)
        const release = () => {
          const remaining = scope.callers.get(callerKey) - 1
          if (remaining === 0) scope.callers.delete(callerKey)
          else scope.callers.set(callerKey, remaining)
          if (--scope.total === 0) active.delete(name)
        }
        const releaseGeneration = generation && generations.hold(generation)
        try {
          if (!generation) return releaseAfterAnswer(await handler.handle(publicRequest), release)
          const budget = generation.functionTimeouts[name]
          const supplied = headers.get(functionCallHeaders.timeout)
          const deadline = supplied !== null && /^\d{1,6}$/u.test(supplied) ? Math.min(Number(supplied), budget) : budget
          const answer = await handler.handle(publicRequest, Math.max(1, deadline), bodyBytes)
          return releaseAfterAnswer(answer, release)
        } catch (error) {
          release()
          if (generation) {
            const late = error?.name === 'TimeoutError'
            logCall(late ? ' did not answer in time.' : ' failed.')
            return new Response(late ? 'Function timed out' : 'Function unavailable', {
              status: late ? 504 : 500, headers: { 'registry-function-outcome': 'unknown' },
            })
          }
          logCall(' failed.')
          return new Response('Function unavailable', { status: 500 })
        } finally {
          releaseGeneration?.()
        }
      }
      try {
        return await answerInTime(Promise.resolve().then(() => handler(publicRequest)), timeoutFor(name),
          () => logCall(' did not answer in time.'))
      } catch {
        logCall(' failed.')
        return new Response('Function unavailable', { status: 500 })
      }
    },
  })
  await server.ready()
  return { origin: new URL(server.url).origin, close: () => server.close(true) }
}
