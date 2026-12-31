export { assertClientVersion } from './version.ts'

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue }

/**
 * The fixed header a page client sends on every call. The session part in front of a page
 * requires it on every route. A client with a token provider, which runs on a server, does
 * not send it. Its name and value live only here.
 */
export const registryClientHeader = { name: 'Registry-Client', value: 'page' } as const

/**
 * The headers the session service's check sets on a call it admits to a service function: the
 * call pass, the call ID (32 lower-case hex, also the call's trace ID), the time left in
 * milliseconds, and the caller. The caller header is base64url, without padding, of the JSON of
 * the caller: `{"kind": "person", "via": "page", "person": {"subject", "issuer", "signInKind",
 * "claims"}}` for a person's page call, or `{"kind": "service", "via", "role"}` for a service.
 * The check names the caller from what it verified, never from a credential the function sees.
 * A page call also carries the party it was admitted for, in the same encoding: `{"register",
 * "party"}`, or `null` for a person who acts in their own name. It is a header of its own, so a
 * binding that does not know it serves the call as before.
 * A pass is `rsp1_`, an 8-character boot ID, `_` and 43 base64url characters, and the function host
 * gives it back with `DELETE /registry-call-pass`. The pass is the only credential a function holds.
 * Its generated clients send it as their bearer credential to the gateway's internal listener, which
 * swaps it for the caller's own credential for each product the function declares. Only a check
 * sets a header whose name starts with `registry-call-`: the gateway removes every such header from
 * every request and answer it relays. The function's binding reads these headers and removes them
 * from the request its handler gets. The names live here. The local preview keeps a copy its tests
 * hold equal to this one.
 */
export const functionCallHeaders = Object.freeze({
  pass: 'registry-call-pass',
  id: 'registry-call-id',
  timeout: 'registry-call-timeout',
  caller: 'registry-call-caller',
  actingFor: 'registry-call-acting-for',
} as const)

/** The binding's write outcome on an error response returned by a handler. */
export const functionOutcomeHeader = 'registry-function-outcome'

function markedFunctionOutcome(value: string | null | undefined): 'unknown' | 'not-written' | undefined {
  const values = value?.split(',').map(item => item.trim().toLowerCase())
  if (values?.includes('unknown')) return 'unknown'
  if (values?.includes('not-written')) return 'not-written'
  return undefined
}

/** @internal Recognizes the binding's marker, including combined header values. */
export function hasUnknownFunctionOutcome(value: string | null | undefined): boolean {
  return markedFunctionOutcome(value) === 'unknown'
}

/**
 * The headers a function's binding sends to the gateway's internal listener beside the pass: the
 * authority a product call acts with (`caller` or `service`), the digest of the declaration and of
 * the bundle the function was built from, and, on release, the function status and a public
 * product refusal when one occurred. A caller sends these to a check, so their names cannot start with `registry-call-`. The
 * local preview keeps a copy its tests hold equal to this one.
 */
export const functionDoorHeaders = Object.freeze({
  authority: 'registry-function-authority',
  declarationDigest: 'registry-declaration-digest',
  bundleDigest: 'registry-bundle-digest',
  status: 'registry-function-status',
  productRefused: 'registry-function-product-refused',
} as const)

export interface ClientOptions {
  baseUrl: string | URL
  profile?: string
  /**
   * Runs on each call for a bearer credential. Leave it out in a page whose session part
   * signs calls: the client then sends no `Authorization` and sends cookies to its own
   * origin only.
   */
  token?: () => string | undefined | Promise<string | undefined>
  transport?: 'verified-tls' | 'loopback-plaintext'
  refuseDevelopmentPeer?: boolean
  timeoutMs?: number
  maxResponseBytes?: number
  /** Custom transport, also given the operation's mutation classification. */
  fetch?: (input: RequestInfo | URL, init?: RequestInit, operation?: Readonly<Pick<Operation, 'mutating'>>) => Promise<Response>
  /** Supplies a key for each keyed write in a function call. */
  writeIdempotencyKey?: (operationId: string, supplied?: string) => string
  /** Observes a failed exchange before the client returns its error. */
  onFailure?: (error: RegistryError) => void
  /** @internal Tracks a binding's mutation through credential acquisition and response decoding. */
  observeMutation?: (signal: AbortSignal) => (outcome: 'unknown' | 'written' | 'not-written') => void
}

export interface CallOptions {
  signal?: AbortSignal
  idempotencyKey?: string
  onProgress?: (loaded: number, total: number | undefined) => void
  /**
   * Largest answer body this call reads. A JSON or text call reads up to the client's
   * `maxResponseBytes` without it. A byte transfer has no default cap. A page 401 or 503 is read up to
   * the larger of this and the client's `maxResponseBytes`.
   */
  maxResponseBytes?: number
}

export interface RequestValues extends CallOptions {
  path?: object
  query?: object
  headers?: object
  body?: unknown
  accept?: string
  contentType?: string
}

export interface ResponseVariant {
  mediaType?: string
  mode: 'json' | 'empty' | 'binary' | 'text'
  validate?: (value: unknown) => boolean
}

export interface Operation {
  method: string
  path: string
  operationId?: string
  product?: string
  accessProfileParameter?: boolean
  accessProfileRequired?: boolean
  keyed?: boolean
  quotedIdempotencyKey?: boolean
  mutating?: boolean
  notifications?: boolean
  requiresExistingKey?: boolean
  signed?: boolean
  anonymous?: boolean
  requestMediaType?: string
  requestMediaTypes?: string[]
  commaQuery?: string[]
  nonEmptyQuery?: string[]
  /** Optional body fields that narrow a write: JSON must not drop one the caller named. */
  keptBodyFields?: string[]
  problemValidators?: Record<string, (value: unknown, headers: Headers) => boolean>
  tracedProblems?: string[]
  emptyRefusals?: readonly (404 | 410)[]
  oauthErrorValidators?: Record<string, (value: unknown) => boolean>
  /** Filter JSON within the exchange, using its resolved credential only for matching. */
  filterJson?: (value: unknown, reflectsCredential: (value: unknown) => boolean) => unknown
  responses: Record<number, readonly ResponseVariant[]>
}

export interface Answer<T> {
  data: T
  status: number
  headers: Headers
  developmentPeer: boolean
  idempotencyKey?: string
}

export interface WireBytes<Media extends string = string> { bytes: Uint8Array; mediaType: Media }
export interface WireText<Media extends string = string> { text: string; mediaType: Media }

export type ErrorKind = 'refused' | 'unreachable' | 'unexpected'
export type ErrorReason = 'token' | 'input' | 'network' | 'timeout' | 'aborted'
  | 'too-large' | 'development-peer' | 'media' | 'schema' | 'unsafe-integer' | 'status' | 'stale' | 'sign-in-expired' | 'configuration' | 'busy'

interface ErrorInfo {
  product?: string
  /** Set by code that raises an error itself, never by an answer that arrived on the wire. */
  raisedByClient?: boolean
  reason: ErrorReason
  kind: ErrorKind
  status?: number
  problem?: Record<string, unknown>
  oauthError?: string
  raw?: Uint8Array
  idempotencyKey?: string
  outcomeUnknown: boolean
  retryAfterSeconds?: number
  callId?: string
}

// For developers, in `message` and `product`. The sentence a person reads names no module.
function configurationMessage(product = 'registry'): string {
  return `The ${product} service refused this page's session. Check the service configuration.`
}

export class RegistryError extends Error implements ErrorInfo {
  readonly product?: string
  /** True for an error the client raised itself, whose `client.` code and `detail` are its own words. */
  readonly raisedByClient: boolean
  readonly kind: ErrorKind
  readonly reason: ErrorReason
  readonly status?: number
  readonly problem?: Record<string, unknown>
  readonly oauthError?: string
  readonly #raw?: Uint8Array
  get raw(): Uint8Array | undefined { return this.#raw?.slice() }
  readonly idempotencyKey?: string
  readonly outcomeUnknown: boolean
  readonly retryAfterSeconds?: number
  readonly code?: string
  readonly detail?: string
  readonly traceId?: string
  /** A failed function call's ID, from its `Registry-Call-Id` answer header, for a page to show as a reference. */
  readonly callId?: string

  constructor(info: ErrorInfo) {
    super(info.reason === 'configuration' ? configurationMessage(info.product) : 'Registry request ' + info.kind)
    this.name = 'RegistryError'
    this.product = info.product
    this.raisedByClient = info.raisedByClient === true
    this.kind = info.kind
    this.reason = info.reason
    this.status = info.status
    this.problem = info.problem
    this.oauthError = info.oauthError
    this.#raw = info.raw
    this.idempotencyKey = info.idempotencyKey
    this.outcomeUnknown = info.outcomeUnknown
    this.retryAfterSeconds = info.retryAfterSeconds
    this.callId = info.callId
    const { code, detail, traceId } = info.problem ?? {}
    this.code = typeof code === 'string' ? code : undefined
    this.detail = typeof detail === 'string' ? detail : undefined
    this.traceId = typeof traceId === 'string' ? traceId : undefined
  }
}

const invalidBase = () => new TypeError('Invalid registry base URL')

const tokenOverHttp = () => new TypeError('A client with a token needs an https base URL, or a loopback host.')

const invalidTransport = () => new TypeError('Invalid registry destination transport')

/**
 * The IPv4 address an IPv6 literal carries in its last 32 bits: the mapped (`::ffff:`), NAT64 (`64:ff9b::`) and
 * IPv4-compatible (`::`) forms, which the URL parser writes as two hex groups. An operating system sends a mapped
 * literal to the IPv4 address.
 */
function embeddedIpv4(hostname: string): string | undefined {
  const groups = /^\[(?:::ffff:|64:ff9b::|::)([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/u.exec(hostname)
  if (!groups) return undefined
  const high = Number.parseInt(groups[1]!, 16)
  const low = Number.parseInt(groups[2]!, 16)
  return `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`
}

/** A literal no base may name under any scheme: cloud metadata, the "this network" block and multicast. */
function deniedHost(hostname: string): boolean {
  const embedded = embeddedIpv4(hostname)
  if (embedded !== undefined) return deniedHost(embedded)
  if (hostname === '[::]') return true
  const ipv4 = /^(\d{1,3})\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u.exec(hostname)
  if (ipv4) {
    const first = Number(ipv4[1])
    return first === 0 || first >= 224 && first <= 239 || hostname === '169.254.169.254' || hostname === '100.100.100.200'
  }
  if (hostname.startsWith('[')) {
    const leading = hostname.slice(1).split(':', 1)[0]!
    return (leading !== '' && (Number.parseInt(leading, 16) & 0xff00) === 0xff00) || hostname === '[fd00:ec2::254]'
  }
  return false
}

export function rejectRetiredTransportOptions(options: object): void {
  if ('allowedPrivateCidrs' in options && options.allowedPrivateCidrs !== undefined) throw invalidTransport()
}

function baseAddress({ baseUrl, transport, token }: ClientOptions): string {
  let input = String(baseUrl)
  // A path such as /registry resolves against the page origin where one exists.
  if (/^\/(?!\/)/u.test(input)) {
    const origin = (globalThis as { location?: { origin?: unknown } }).location?.origin
    if (typeof origin === 'string') input = origin + input
  }
  if (!/^https?:\/\/[^/]+/iu.test(input) || /[\s\\?#]/u.test(input) || /^https?:\/\/[^/]*@/iu.test(input)) {
    throw invalidBase()
  }
  const authorityAndPath = input.slice(input.indexOf('://') + 3)
  const slash = authorityAndPath.indexOf('/')
  // Dot segments, plain or percent-encoded, would move the base to another route prefix.
  if (authorityAndPath.includes('//') || slash >= 0 && authorityAndPath.slice(slash + 1).split('/')
    .some(segment => /^(?:\.|%2e){1,2}$/iu.test(segment))) {
    throw invalidBase()
  }
  let url: URL
  try {
    url = new URL(input)
  } catch {
    // The parser's own error can carry the rejected input, so it is replaced by the fixed one.
    throw invalidBase()
  }
  const { hostname, protocol } = url
  if (url.username || url.password || deniedHost(hostname)) throw invalidBase()
  const https = protocol === 'https:'
  const loopback = hostname === 'localhost' || hostname === '[::1]' || /^127(\.\d{1,3}){3}$/u.test(hostname)
  if (transport !== undefined && transport !== (https ? 'verified-tls' : 'loopback-plaintext')) throw invalidTransport()
  if (!https && !loopback) {
    if (transport === 'loopback-plaintext') throw invalidTransport()
    if (token !== undefined) throw tokenOverHttp()
    throw invalidBase()
  }
  return url.href.replace(/\/+$/u, '')
}

class InputError extends TypeError {}

// Headers that carry a person's source credential or select their source profile. Only a server client sends them.
const pageSourceHeaders = ['registry-source-authorization', 'registry-source-profile']

function quoteIdempotencyKey(value: string): string {
  // RFC 8941 Section 3.3.3 String (visible ASCII and SP, bounded to 1..=200 characters and 202 wire bytes).
  if (value.length < 1 || value.length > 200 || /[^\x20-\x7e]/u.test(value)) {
    throw new InputError('Invalid idempotency key')
  }
  const quoted = '"' + value.replaceAll('\\', '\\\\').replaceAll('"', '\\"') + '"'
  if (quoted.length > 202) throw new InputError('Invalid idempotency key')
  return quoted
}

function endpoint(base: string, operation: Operation, values: RequestValues, profile: string | undefined): URL {
  const template = operation.path
  if (!/^\/(?!\/)[a-zA-Z0-9_./{}:-]+$/u.test(template) || template.split('/').some(part => part === '.' || part === '..')) {
    throw new InputError('Invalid operation path')
  }
  const url = new URL(base + template.replace(/\{([^{}]+)\}/gu, (_, name: string) => {
    const value = (values.path as Record<string, unknown> | undefined)?.[name]
    if (typeof value !== 'string' && typeof value !== 'number') throw new InputError('Missing path value')
    if (value === '' || value === '.' || value === '..' || typeof value === 'number' && (!Number.isFinite(value) || value < 0)) throw new InputError('Invalid path value')
    return encodeURIComponent(value)
  }))
  for (const [key, value] of Object.entries(values.query ?? {})) {
    if (Array.isArray(value) && value.length === 0 && operation.nonEmptyQuery?.includes(key)) {
      throw new InputError('This query parameter requires at least one value')
    }
    const entries = Array.isArray(value) ? operation.commaQuery?.includes(key) ? [value.join(',')] : value : [value]
    for (const entry of entries) {
      if (entry !== undefined) url.searchParams.append(key, String(entry))
    }
  }
  if (operation.accessProfileParameter && !url.searchParams.has('accessProfile')) {
    if (profile !== undefined) url.searchParams.set('accessProfile', profile)
    else if (operation.accessProfileRequired) throw new InputError('This call needs an access profile')
  }
  return url
}

function mediaType(value: string | null): string {
  return (value ?? '').split(';', 1)[0]!.trim().toLowerCase()
}

export function isJsonMedia(value: string): boolean {
  return value === 'application/json' || /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+\+json$/iu.test(value)
}

function retryAfter(value: string | null): number | undefined {
  if (!value || !/^[0-9]+$/u.test(value)) return undefined
  const seconds = Number(value)
  return seconds >= 1 && seconds <= 86_400 ? seconds : undefined
}

function responseTraceId(headers: Headers): string | undefined {
  const match = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/u.exec(headers.get('traceparent') ?? '')
  if (match && !/^0+$/u.test(match[1]!) && !/^0+$/u.test(match[2]!)) return match[1]
}

export function matchesTrace(headers: Headers, trace: unknown): boolean {
  const id = responseTraceId(headers)
  return id !== undefined && id === trace
}

function matchesNotificationsProblem(headers: Headers, problem: Record<string, unknown>): boolean {
  return typeof problem.code === 'string' && matchesTrace(headers, problem.traceId) &&
    problem.type === 'https://id.registrystack.org/problems/registry-notifications/' + problem.code.replaceAll('.', '/')
}

function containsCredential(value: unknown, token: string): boolean {
  const pending = [value]
  while (pending.length) {
    const item = pending.pop()
    if (typeof item === 'string' && item.includes(token)) return true
    if (item && typeof item === 'object') {
      for (const [key, member] of Object.entries(item)) {
        if (key.includes(token)) return true
        pending.push(member)
      }
    }
  }
  return false
}

class UnsafeInteger extends Error {}

function decodeJson(bytes: Uint8Array): unknown {
  return JSON.parse(decoder.decode(bytes), (_key, value: unknown) => {
    if (typeof value === 'number' &&
        (!Number.isFinite(value) || Number.isInteger(value) && !Number.isSafeInteger(value))) {
      throw new UnsafeInteger()
    }
    return value
  })
}

function abortable<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason)
    signal.addEventListener('abort', abort, { once: true })
    if (signal.aborted) abort()
    promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort))
  })
}

class AnswerTooLarge extends Error {}
class RedirectedAnswer extends Error {}

type ResponseHead = Pick<Response, 'headers' | 'status'>
type Progress = NonNullable<CallOptions['onProgress']>

function progressReporter(callback: Progress): Progress {
  let reported = false
  return (loaded, total) => {
    try {
      callback(loaded, total)
    } catch {
      if (!reported) {
        reported = true
        console.error('Registry progress callback failed.')
      }
    }
  }
}

function responseLength(headers: Headers): number | undefined {
  const length = headers.get('content-length')
  const encoding = headers.get('content-encoding')
  if (!length || !/^[0-9]+$/u.test(length) || encoding && encoding.toLowerCase() !== 'identity') return undefined
  const total = Number(length)
  return Number.isSafeInteger(total) ? total : undefined
}

// The members of XMLHttpRequest the upload path uses. The code reads it through this type
// so it type-checks without a DOM library.
interface ProgressEventLike { loaded: number; total: number; lengthComputable: boolean }
interface XhrTarget {
  addEventListener(type: 'progress', listener: (event: ProgressEventLike) => void): void
  addEventListener(type: 'load' | 'readystatechange' | 'error' | 'abort', listener: () => void): void
}
interface XhrRequest extends XhrTarget {
  readonly upload: XhrTarget
  readonly readyState: number
  readonly status: number
  readonly response: unknown
  readonly responseURL: string
  responseType: string
  withCredentials: boolean
  open(method: string, url: string): void
  setRequestHeader(name: string, value: string): void
  getAllResponseHeaders(): string
  send(body?: RequestBody): void
  abort(): void
}
const xhrConstructor = (): (new () => XhrRequest) | undefined => {
  const found = (globalThis as { XMLHttpRequest?: unknown }).XMLHttpRequest
  return typeof found === 'function' ? found as new () => XhrRequest : undefined
}

function xhrBytes(Request: new () => XhrRequest, url: URL, method: string, headers: Headers, body: RequestBody,
    signal: AbortSignal, answerLimit: (head: ResponseHead) => number, progress: Progress,
    receive: (head: ResponseHead) => void, moved: () => void, download: () => boolean): Promise<Uint8Array> {
  let abort: (() => void) | undefined
  return new Promise<Uint8Array>((resolve, reject) => {
    const request = new Request()
    request.open(method, url.href)
    request.withCredentials = false
    request.responseType = 'arraybuffer'
    headers.forEach((value, name) => request.setRequestHeader(name, value))
    const size = bodySize(body)
    let sent = false
    let lastUploaded = -1
    let limit = Infinity
    let head: ResponseHead | undefined
    let lastDownloaded = 0

    const stop = (error: unknown) => {
      reject(error)
      request.abort()
    }
    abort = () => stop(signal.reason)
    const finishUpload = () => {
      if (sent) return
      sent = true
      moved()
      if (lastUploaded !== size) progress(size, size)
    }
    const receiveHead = () => {
      if (request.responseURL && request.responseURL !== url.href) throw new RedirectedAnswer()
      if (head || request.status === 0) return
      const receivedHeaders = new Headers()
      for (const line of request.getAllResponseHeaders().split('\r\n')) {
        const separator = line.indexOf(':')
        if (separator > 0) receivedHeaders.append(line.slice(0, separator), line.slice(separator + 1).trim())
      }
      head = { status: request.status, headers: receivedHeaders }
      receive(head)
      limit = answerLimit(head)
      moved()
    }
    const reportDownload = (loaded: number) => {
      if (!download() || !head || head.status < 200 || head.status >= 300 || loaded <= lastDownloaded) return
      lastDownloaded = loaded
      const total = responseLength(head.headers)
      progress(loaded, total !== undefined && total >= loaded ? total : undefined)
    }
    request.upload.addEventListener('progress', event => {
      if (sent) return
      lastUploaded = event.loaded
      progress(event.loaded, event.lengthComputable ? event.total : event.loaded === size ? size : undefined)
    })
    request.upload.addEventListener('load', finishUpload)
    request.addEventListener('readystatechange', () => {
      if (request.readyState !== 2) return
      try { receiveHead() } catch (error) { stop(error) }
    })
    request.addEventListener('progress', event => {
      if (event.loaded > limit) stop(new AnswerTooLarge())
      else {
        moved()
        reportDownload(event.loaded)
      }
    })
    request.addEventListener('load', () => {
      try {
        receiveHead()
        if (!head) throw new Error('Registry request failed')
        const bytes = new Uint8Array(request.response as ArrayBuffer)
        if (bytes.length > limit) throw new AnswerTooLarge()
        finishUpload()
        reportDownload(bytes.length)
        resolve(bytes)
      } catch (error) {
        stop(error)
      }
    })
    request.addEventListener('error', () => reject(new Error('Registry request failed')))
    request.addEventListener('abort', () => reject(signal.reason))
    signal.throwIfAborted()
    signal.addEventListener('abort', abort, { once: true })
    try {
      request.send(body)
    } catch (error) {
      reject(error)
    }
  }).finally(() => { if (abort) signal.removeEventListener('abort', abort) })
}

/**
 * A byte transfer sends or answers with bytes rather than JSON: a request body that is not
 * JSON or form fields, or a success answer read as bytes.
 */
export function isTransfer(operation: Operation): boolean {
  const media = operation.requestMediaTypes ?? (operation.requestMediaType ? [operation.requestMediaType] : [])
  return media.some(entry => !isJsonMedia(mediaType(entry)) && mediaType(entry) !== 'application/x-www-form-urlencoded')
    || Object.entries(operation.responses).some(([status, variants]) =>
      Number(status) >= 200 && Number(status) < 300 && variants.some(variant => variant.mode === 'binary'))
}

// Fetch cannot report upload progress, so while a body is sent the wait for the answer
// grows by one second for each 16 KiB, an upload rate of 128 kbit/s.
const uploadAllowanceMs = (bytes: number) => Math.ceil(bytes / 16_384) * 1000
const longestTimer = 2_147_483_647

type RequestBody = string | Blob | Uint8Array<ArrayBuffer>

function bodySize(body: RequestBody | undefined): number {
  if (body === undefined) return 0
  if (typeof body === 'string') return new TextEncoder().encode(body).length
  if (body instanceof Blob) return body.size
  return body.length
}

async function readBytes(response: Response, maxBytes: number, signal: AbortSignal,
    moved?: () => void, progress?: Progress): Promise<Uint8Array> {
  if (!response.body) return new Uint8Array()
  const reader = response.body.getReader()
  const chunks: Uint8Array[] = []
  let size = 0
  let total = progress ? responseLength(response.headers) : undefined
  try {
    while (true) {
      const chunk = await abortable(reader.read(), signal)
      if (chunk.done) break
      moved?.()
      size += chunk.value.length
      if (size > maxBytes) throw new AnswerTooLarge()
      if (total !== undefined && size > total) total = undefined
      progress?.(size, total)
      chunks.push(chunk.value)
    }
  } catch (error) {
    void reader.cancel().catch(() => {})
    throw error
  } finally {
    reader.releaseLock()
  }
  const bytes = new Uint8Array(size)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.length
  }
  return bytes
}

const decoder = new TextDecoder('utf-8', { fatal: true })

function parseProblem(raw: Uint8Array, media: string): Record<string, unknown> | undefined {
  if (media !== 'application/problem+json') return undefined
  try {
    const value = decodeJson(raw)
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const problem = value as Record<string, unknown>
      if (['type', 'title', 'code', 'detail', 'traceId'].every(key =>
        !Object.hasOwn(problem, key) || typeof problem[key] === 'string') &&
        (typeof problem.title === 'string' || typeof problem.code === 'string')) return problem
    }
  } catch (error) {
    if (error instanceof UnsafeInteger) throw error
    return undefined
  }
}

// The session service sets this header on its own answers, and the gateway removes it from every
// forwarded reply, so a product cannot produce it.
const sessionAnswerHeader = 'registry-session-answer'
const sessionProblemBase = 'https://id.registrystack.org/problems/registry-platform/session/'

const endedCallResponses = new WeakSet<ResponseHead>()

/** @internal The generated binding has verified this exact response from the pass door. */
export function markFunctionCallEnded(response: Response): void {
  endedCallResponses.add(response)
}

// A product's ordinary reply never carries the gateway's answer marker.
function markedProblem(raw: Uint8Array, media: string, headers: Headers, code: string, type: string,
    status: number): Record<string, unknown> | undefined {
  if (media !== 'application/problem+json' || headers.get(sessionAnswerHeader) !== '1') return undefined
  try {
    const value = JSON.parse(decoder.decode(raw)) as unknown
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
    const problem = value as Record<string, unknown>
    return problem.code === code && problem.status === status && problem.type === type ? problem : undefined
  } catch {
    return undefined
  }
}

function sessionProblem(raw: Uint8Array, media: string, headers: Headers, answer: string, status: number) {
  return markedProblem(raw, media, headers, 'session.' + answer, sessionProblemBase + answer, status)
}

interface SessionFailure { kind: ErrorKind; reason: ErrorReason; notForwarded: boolean; problem?: Record<string, unknown> }

// A read answered busy is tried once more, after Retry-After but never later than this.
const longestBusyWaitMs = 2_000

/**
 * How a page reads the session service's own answer to one of its calls: an expired sign-in, a
 * session check that cannot complete, or a function admission refused for time or capacity.
 * Undefined for any other answer, which is the product's or the function's own.
 */
function sessionFailure(raw: Uint8Array, media: string, headers: Headers, status: number): SessionFailure | undefined {
  if (status === 401 && sessionProblem(raw, media, headers, 'expired', status)) {
    return { kind: 'refused', reason: 'sign-in-expired', notForwarded: true }
  }
  const timedOut = status === 504 ? sessionProblem(raw, media, headers, 'function-timeout', status) : undefined
  if (timedOut) return { kind: 'unreachable', reason: 'timeout', notForwarded: true, problem: timedOut }
  const unavailable = status === 503 ? sessionProblem(raw, media, headers, 'unavailable', status) : undefined
  if (unavailable) return { kind: 'unreachable', reason: 'status', notForwarded: true, problem: unavailable }
  const busy = status === 503 ? sessionProblem(raw, media, headers, 'busy', status) : undefined
  return busy ? { kind: 'unreachable', reason: 'busy', notForwarded: true, problem: busy } : undefined
}

// The local preview uses the gateway marker on its Casework relay failures.
function previewPairFailure(raw: Uint8Array, media: string, headers: Headers, status: number): SessionFailure | undefined {
  if (status !== 502 && status !== 504) return undefined
  const suffix = status === 502 ? 'upstream-failed' : 'timeout'
  const problem = markedProblem(raw, media, headers, 'function.' + suffix, functionProblemBase + suffix, status)
  const callId = answerCallId(headers)
  if (callId === undefined || problem?.traceId !== callId || typeof problem.outcomeUnknown !== 'boolean') return undefined
  return { kind: 'unreachable', reason: 'status', notForwarded: !problem.outcomeUnknown, problem }
}

function pause(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    const aborted = () => new RegistryError({ kind: 'unreachable', reason: 'aborted', outcomeUnknown: false })
    if (signal?.aborted) { reject(aborted()); return }
    const onAbort = () => { clearTimeout(timer); reject(aborted()) }
    const timer = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve() }, ms)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

/**
 * Runs `attempt`, and runs it once more when the session service answered it busy with a
 * Retry-After that `retry` accepts. The wait and the second attempt fit in the time left before
 * `deadline`, a `performance.now()` time, or the call is not tried again. The second attempt gets
 * that time left as its budget.
 */
async function onceMoreWhenBusy<T>(attempt: (budget?: number) => Promise<T>, deadline: number,
    signal: AbortSignal | undefined, retry: (error: RegistryError) => boolean): Promise<T> {
  try {
    return await attempt()
  } catch (error) {
    if (!(error instanceof RegistryError) || error.reason !== 'busy' || error.retryAfterSeconds === undefined
        || !retry(error)) throw error
    const delay = Math.min(error.retryAfterSeconds * 1000, longestBusyWaitMs)
    if (deadline - performance.now() - delay < 1) throw error
    await pause(delay, signal)
    // The pause can end later than asked, so what is left is measured again.
    const left = Math.floor(deadline - performance.now())
    if (left < 1) throw error
    return attempt(left)
  }
}

/** Check the prefix accepted by the register transport and generator. */
export function validRegisterRoutePrefix(routePrefix: string): boolean {
  return routePrefix === '' || (typeof routePrefix === 'string'
    && /^\/(?!\/)[a-zA-Z0-9_./:-]+$/u.test(routePrefix)
    && !routePrefix.includes('//') && !routePrefix.split('/').some(part => part === '.' || part === '..'))
}

export class Transport {
  readonly #base: string
  readonly #options: ClientOptions & { callerDoorAnswers?: WeakSet<ResponseHead> }
  readonly #timeout: number
  readonly #limit: number

  constructor(options: ClientOptions) {
    // One read of each option, so the check and the kept copy cannot disagree.
    const copy = { ...options }
    rejectRetiredTransportOptions(copy)
    this.#base = baseAddress(copy)
    this.#timeout = copy.timeoutMs ?? 10_000
    this.#limit = copy.maxResponseBytes ?? 8 * 1024 * 1024
    if (!Number.isSafeInteger(this.#timeout) || this.#timeout < 1 || this.#timeout > 2_147_483_647
        || !Number.isSafeInteger(this.#limit) || this.#limit < 1) throw new RangeError('Invalid transport bounds')
    this.#options = copy
  }

  get profile(): string | undefined { return this.#options.profile }

  register(routePrefix: string, profile = this.profile): Transport {
    if (!validRegisterRoutePrefix(routePrefix)) throw new TypeError('Invalid register route prefix')
    const base = this.#base + routePrefix.replace(/\/$/u, '')
    return new Transport({ ...this.#options, baseUrl: base, profile })
  }

  async call<T>(operation: Operation, values?: RequestValues): Promise<Answer<T>> {
    // One monotonic deadline for the whole call, the busy wait and second attempt included.
    const deadline = performance.now() + this.#timeout
    // A read the session part answered busy, with a Retry-After, is tried once more. A write is not:
    // its caller retries under the same idempotency key. The wait and the second attempt fit in the
    // time the call has left, or the read is not tried again.
    try {
      return await onceMoreWhenBusy(budget => this.#call<T>(this.#base, this.profile, operation, values, budget),
        deadline, values?.signal, () => operation.mutating !== true)
    } catch (error) {
      if (error instanceof RegistryError) this.#options.onFailure?.(error)
      throw error
    }
  }

  async #call<T>(base: string, profile: string | undefined, operation: Operation, values: RequestValues = {},
    budget = this.#timeout): Promise<Answer<T>> {
    const deadline = new AbortController()
    // A JSON call has one deadline for the whole exchange. A byte transfer restarts it
    // while bytes move, so it fails only when the transfer stalls.
    const successVariants = Object.entries(operation.responses)
      .filter(([status]) => Number(status) >= 200 && Number(status) < 300)
      .flatMap(([, variants]) => variants)
    const mixedResponse = successVariants.some(variant => variant.mode === 'binary')
      && successVariants.some(variant => variant.mode === 'json')
    let transfer = !mixedResponse && isTransfer(operation)
    let timer: ReturnType<typeof setTimeout> | undefined
    const wait = (ms: number) => {
      clearTimeout(timer)
      timer = setTimeout(() => deadline.abort(), Math.min(ms, longestTimer))
    }
    wait(budget)
    let response: ResponseHead | undefined
    let raw: Uint8Array | undefined
    let developmentPeer = false
    let problem: Record<string, unknown> | undefined
    let oauthError: string | undefined
    let idempotencyKey: string | undefined
    let token: string | undefined
    let dispatched = false
    let stage: ErrorReason = 'input'
    let callerSignal: AbortSignal | undefined
    let ownError: RegistryError | undefined
    let finishMutation: ReturnType<NonNullable<ClientOptions['observeMutation']>> | undefined
    let succeeded = false
    const pageMode = this.#options.token === undefined && !operation.signed && !operation.anonymous
    const failure = (kind: ErrorKind, reason: ErrorReason, notForwarded = false) => {
      const status = response?.status
      const outcomeUnknown = !notForwarded && operation.mutating === true && dispatched && (
        status === undefined || status === 0 || status >= 500 || status >= 200 && status < 400 ||
        (reason === 'timeout' || reason === 'aborted') && (status < 400 || status >= 500)
      )
      ownError = new RegistryError({
        kind, reason, status: status === 0 ? undefined : status, raw, problem, oauthError,
        // Only the two failures a developer must route to a service name it.
        product: pageMode && status === 401 && (reason === 'configuration' || reason === 'too-large')
          ? operation.product ?? 'registry' : undefined,
        idempotencyKey: token && idempotencyKey?.includes(token) ? undefined : idempotencyKey,
        retryAfterSeconds: (this.#options.onFailure && (status === 429 || status === 503))
          || (operation.notifications && status === 429 && problem) || reason === 'busy'
          ? retryAfter(response?.headers.get('retry-after') ?? null) : undefined,
        outcomeUnknown,
      })
      return ownError
    }
    const receive = (head: ResponseHead) => {
      response = head
      if (mixedResponse) {
        const media = mediaType(head.headers.get('content-type'))
        transfer = operation.responses[head.status]?.some(variant =>
          variant.mode === 'binary' && (mediaType(variant.mediaType ?? null) === media
            || variant.mediaType === '*/*' && media !== '' && !isJsonMedia(media))) ?? false
      }
      developmentPeer = head.headers.get('registry-posture')?.split(',').some(value =>
        /^[\t\n\f\r ]*development[\t\n\f\r ]*$/u.test(value)) ?? false
      if (developmentPeer && this.#options.refuseDevelopmentPeer) {
        throw failure('refused', 'development-peer')
      }
    }
    try {
      callerSignal = values.signal
      const signal = callerSignal ? AbortSignal.any([deadline.signal, callerSignal]) : deadline.signal
      const cap = values.maxResponseBytes
      if (cap !== undefined && (!Number.isSafeInteger(cap) || cap < 1)) throw new InputError('Invalid response cap')
      if (operation.keyed) {
        idempotencyKey = values.idempotencyKey
        if (operation.requiresExistingKey && !idempotencyKey) {
          throw new InputError('Receipt lookup requires its original idempotency key')
        }
        if (!operation.mutating || !this.#options.writeIdempotencyKey) {
          idempotencyKey ??= crypto.randomUUID()
        }
      }
      const url = endpoint(base, operation, values, profile)
      // The session part forwards a page's calls, so a page client stays on the page's own origin.
      const pageOrigin = (globalThis as { location?: { origin?: unknown } }).location?.origin
      if (pageMode && typeof pageOrigin === 'string' && url.origin !== pageOrigin) {
        throw new InputError('A page client calls only its own origin')
      }
      const headers = new Headers()
      for (const [key, value] of Object.entries(values.headers ?? {})) {
        // Source credentials and profiles are set by the server handling the review.
        if (this.#options.token === undefined && pageSourceHeaders.includes(key.toLowerCase())) {
          throw new InputError('A page client cannot send ' + key + '. Casework source access is configured on the server.')
        }
        if (['authorization', 'cookie', 'idempotency-key'].includes(key.toLowerCase())) continue
        if (value !== undefined) headers.set(key, String(value))
      }
      // Only a page client, which has no token, names itself. A server client does not send it.
      if (this.#options.token === undefined && !operation.anonymous) headers.set(registryClientHeader.name, registryClientHeader.value)
      if (idempotencyKey !== undefined) {
        headers.set('idempotency-key', operation.quotedIdempotencyKey ? quoteIdempotencyKey(idempotencyKey) : idempotencyKey)
      }
      if (values.accept) headers.set('accept', values.accept)
      let body: RequestBody | undefined
      if (values.body !== undefined) {
        const declared = operation.requestMediaTypes ?? [operation.requestMediaType]
        const content = values.contentType ?? operation.requestMediaType
        if (!content || mediaType(content).includes('*') ||
            !(declared.includes(content) || declared.includes('*/*') && /^[^/\s]+\/[^/\s]+$/u.test(mediaType(content)))) {
          throw new InputError('Invalid request media type')
        }
        headers.set('content-type', content)
        if (operation.signed) {
          // The signature covers these exact bytes, so they are sent as given.
          if (!(values.body instanceof Uint8Array)) throw new InputError('Signed request body must be the signed bytes')
          body = Uint8Array.from(values.body)
        } else if (!declared.includes('*/*') && isJsonMedia(mediaType(content))) {
          const json = JSON.stringify(values.body)
          const kept = operation.keptBodyFields
          if (kept) {
            const given = Object(values.body)
            const sent = Object(json === undefined ? undefined : JSON.parse(json))
            for (const field of kept) {
              if (field in given && !Object.hasOwn(sent, field)) {
                throw new InputError('Request body field ' + field + ' has no JSON value. Omit it or give it a value')
              }
            }
          }
          body = json
        }
        else if (typeof values.body === 'string') body = values.body
        else if (values.body instanceof Uint8Array) body = Uint8Array.from(values.body)
        // A Blob, including a File, cannot change after it is made, so it is sent as given.
        else if (values.body instanceof Blob) body = values.body
        else throw new InputError('Binary request body must be a Uint8Array, Blob or string')
      }
      signal.throwIfAborted()
      const chooseKey = this.#options.writeIdempotencyKey
      if (operation.keyed && operation.mutating && !operation.requiresExistingKey && chooseKey) {
        if (operation.operationId === undefined) throw new InputError('A keyed function write needs an operation ID')
        try {
          idempotencyKey = chooseKey(operation.operationId, idempotencyKey)
          headers.set('idempotency-key', operation.quotedIdempotencyKey ? quoteIdempotencyKey(idempotencyKey) : idempotencyKey)
        } catch (error) {
          if (error instanceof TypeError) throw new InputError(error.message)
          throw error
        }
      }
      stage = 'token'
      signal.throwIfAborted()
      // Signed and public operations never acquire a bearer credential.
      const source = operation.signed || operation.anonymous ? undefined : this.#options.token
      if (operation.mutating === true) finishMutation = this.#options.observeMutation?.(signal)
      token = source ? await abortable(Promise.resolve(source()), signal) : undefined
      if (token) headers.set('authorization', 'Bearer ' + token)
      signal.throwIfAborted()
      const fetcher = this.#options.fetch ?? globalThis.fetch
      stage = 'network'
      dispatched = true
      // Only page-mode calls send cookies, and only to the page's own origin.
      const progress = (transfer || mixedResponse || operation.signed) && values.onProgress ? progressReporter(values.onProgress) : undefined
      const downloads = progress && successVariants.some(variant => variant.mode === 'binary')
      const size = bodySize(body)
      if (transfer) wait(this.#timeout + uploadAllowanceMs(size))
      const moved = () => { if (transfer) wait(this.#timeout) }
      // Allow a page to read the gateway's dispatch outcome even under a small call cap.
      const answerLimit = (head: ResponseHead) => pageMode && (head.status === 401 || head.status === 503
        || ((head.status === 502 || head.status === 504) && head.headers.get('registry-session-answer') === '1'))
        ? Math.max(cap ?? 0, this.#limit) : cap ?? (transfer ? Number.POSITIVE_INFINITY : this.#limit)
      const Xhr = xhrConstructor()
      if (pageMode && progress && body !== undefined && Xhr !== undefined) {
        raw = await xhrBytes(Xhr, url, operation.method, headers, body, signal, answerLimit, progress,
          receive, moved, () => downloads === true && transfer)
      } else {
        const fetched = await abortable(fetcher(url, {
          method: operation.method, headers, body, redirect: 'manual', credentials: pageMode ? 'same-origin' : 'omit', signal,
        }, operation), signal)
        try {
          receive(fetched)
        } catch (error) {
          void fetched.body?.cancel().catch(() => {})
          throw error
        }
        moved()
        if (body !== undefined) progress?.(size, size)
        raw = await readBytes(fetched, answerLimit(fetched), signal, moved,
          downloads && transfer && fetched.ok ? progress : undefined)
      }
      if (!response) throw new Error('Registry request failed')
      signal.throwIfAborted()
      const media = mediaType(response.headers.get('content-type'))
      // Session refuses an unsupported party before forwarding a page or asCaller request.
      if (response.status === 403 && (pageMode || this.#options.callerDoorAnswers?.has(response))) {
        const refusal = markedProblem(raw, media, response.headers, 'acting-for.unsupported',
          'https://id.registrystack.org/problems/registry-platform/acting-for/unsupported', response.status)
        if (refusal && (!token || !containsCredential(refusal, token))) {
          problem = refusal
          throw failure('refused', 'status', true)
        }
      }
      const session = pageMode
        ? sessionFailure(raw, media, response.headers, response.status) ?? previewPairFailure(raw, media, response.headers, response.status)
        : undefined
      if (session) {
        problem = session.problem
        throw failure(session.kind, session.reason, session.notForwarded)
      }
      const { status, headers: responseHeaders } = response
      if (token && status === 403 && endedCallResponses.delete(response)) {
        const refusal = sessionProblem(raw, media, responseHeaders, 'call-ended', status)
        if (refusal && !containsCredential(refusal, token)) {
          problem = { type: sessionProblemBase + 'call-ended', status, code: 'session.call-ended' }
          throw failure('refused', 'status', true)
        }
      }
      if ((status === 404 || status === 410) && operation.emptyRefusals?.includes(status)
          && raw.length === 0 && !responseHeaders.has('content-type') && responseTraceId(responseHeaders)) {
        throw failure('refused', 'status')
      }
      const variants = operation.responses[status]
      const variant = variants?.find(entry => entry.mediaType !== undefined &&
        (mediaType(entry.mediaType) === media || (entry.mediaType === '*/*' && media !== '')))
        ?? variants?.find(entry => entry.mode === 'empty')
      // A status can carry both an ordinary response and a declared HTTP problem.
      const declaredProblem = !variant
        && media === 'application/problem+json'
        && operation.problemValidators?.[response.status] !== undefined
      if (!variants || declaredProblem) {
        stage = 'schema'
        const problemStatus = operation.problemValidators?.[response.status] ? String(response.status) : 'default'
        const validate = operation.problemValidators?.[problemStatus]
        if (validate && (!operation.notifications || response.headers.get('content-type') === 'application/problem+json')) {
          let candidate: Record<string, unknown> | undefined
          try {
            candidate = parseProblem(raw, media)
          } catch (error) {
            if (!pageMode || response.status !== 401 || !(error instanceof UnsafeInteger)) throw error
          }
          if (candidate && candidate.status === response.status && validate(candidate, response.headers)
              && (!operation.notifications || matchesNotificationsProblem(response.headers, candidate))
              && (!operation.tracedProblems?.includes(problemStatus) || matchesTrace(response.headers, candidate.traceId))
              && (!token || !containsCredential(candidate, token))) problem = candidate
        }
        const validateOAuthError = operation.oauthErrorValidators?.[response.status]
        if (validateOAuthError && media === 'application/json') {
          let candidate: unknown
          try {
            candidate = decodeJson(raw)
          } catch (error) {
            if (error instanceof UnsafeInteger) throw error
          }
          if (validateOAuthError(candidate) && candidate && typeof candidate === 'object'
              && 'error' in candidate && typeof candidate.error === 'string'
              && (!token || !containsCredential(candidate, token))) oauthError = candidate.error
        }
        if (response.status === 401 && pageMode) throw failure('refused', 'configuration')
        const kind = response.status >= 500 || response.status === 0 ? 'unreachable'
          : response.status >= 400 && (problem || oauthError) ? 'refused' : 'unexpected'
        throw failure(kind, response.status === 412 ? 'stale' : 'status')
      }
      if (!variant) throw failure('unexpected', 'media')
      let data: unknown
      stage = 'schema'
      switch (variant.mode) {
        case 'empty':
          if (raw.length !== 0) throw failure('unexpected', 'schema')
          break
        case 'json':
          if (!isJsonMedia(media)) throw failure('unexpected', 'media')
          data = decodeJson(raw)
          if (variant.validate && !variant.validate(data)) throw failure('unexpected', 'schema')
          if (operation.filterJson) {
            data = operation.filterJson(data, value => !!token && containsCredential(value, token))
          }
          break
        case 'text':
          data = { text: decoder.decode(raw), mediaType: media }
          break
        case 'binary':
          data = { bytes: raw, mediaType: media }
          break
      }
      succeeded = true
      return { data: data as T, status: response.status, headers: response.headers, developmentPeer, idempotencyKey }
    } catch (error) {
      if (ownError && error === ownError) throw ownError
      if (stage === 'input' && error instanceof InputError) throw new TypeError(error.message)
      if (error instanceof RedirectedAnswer) {
        response = undefined
        throw failure('unreachable', 'status')
      }
      const reason = deadline.signal.aborted ? 'timeout' : callerSignal?.aborted ? 'aborted'
        : error instanceof AnswerTooLarge ? 'too-large' : error instanceof UnsafeInteger ? 'unsafe-integer' : stage
      const unreachable = ['network', 'timeout', 'aborted', 'token'].includes(reason) || (response?.status ?? 0) >= 500
      throw failure(unreachable ? 'unreachable' : 'unexpected', reason)
    } finally {
      clearTimeout(timer)
      const outcomeUnknown = dispatched && !succeeded && (ownError?.outcomeUnknown || ownError?.kind !== 'refused')
      finishMutation?.(outcomeUnknown ? 'unknown' : succeeded ? 'written' : 'not-written')
    }
  }
}

/** A page's call to one of its service's functions. */
export interface FunctionCallOptions {
  /** The HTTP method, `POST` when absent. */
  method?: string
  /** A path and query below the function's own path, such as `/items/7?view=summary`. */
  path?: string
  query?: Readonly<Record<string, string | number | boolean | undefined>> | URLSearchParams
  /**
   * The request body. A `FormData`, `URLSearchParams`, `Blob` or `Uint8Array` is sent as given, and
   * any other value as JSON.
   */
  body?: unknown
  /** Other request headers. The invoker sets the page header, the idempotency key and a JSON body's type. */
  headers?: Readonly<Record<string, string | undefined>>
  /**
   * The key of this logical call. A call that may write gets a new key when it names none. To try
   * again a call whose outcome is unknown, pass the `idempotencyKey` of its error.
   */
  idempotencyKey?: string
  signal?: AbortSignal
}

/** A function's successful answer. */
export interface FunctionAnswer {
  /** HTTP status, or zero for a browser-filtered redirect. */
  status: number
  headers: Headers
  /** A JSON answer's value, a text answer's text, any other answer's bytes, or undefined when it is empty. */
  data: unknown
  /** The key the call was sent under, when it has one. */
  idempotencyKey?: string
  /** The call's ID, from its `Registry-Call-Id` answer header, for a page to show as a reference. */
  callId?: string
  /** The original answer was a redirect. The invoker did not follow it. */
  redirect?: true
}

export interface FunctionInvokerOptions {
  /**
   * The longest a call may take, its one busy retry included: 65 seconds when absent, a function's
   * longest timeout and 5 seconds for the answer to arrive.
   */
  timeoutMs?: number
  /** The largest answer the invoker reads, 8 MiB when absent. */
  maxResponseBytes?: number
  fetch?: typeof globalThis.fetch
}

export interface FunctionInvoker<Name extends string> {
  attempt(name: Name): (options?: FunctionAttemptOptions) => Promise<FunctionAttemptResult>
  /** @deprecated Use attempt to keep the same key across uncertain answers. */
  invoke(name: Name, options?: FunctionCallOptions): Promise<FunctionAnswer>
}

export interface FunctionAttemptOptions extends Omit<FunctionCallOptions, 'idempotencyKey'> {
  /** Deliberately release a previous unresolved key and send this call under a new one. */
  abandonUnresolved?: boolean
}

/** A request is still unresolved for this method and target. */
export class UnresolvedFunctionAttemptError extends RegistryError {
  constructor(inFlight = false) {
    const detail = inFlight
      ? 'The earlier request is still in progress. Wait for it to finish.'
      : 'The earlier attempt may have gone through. Retry unchanged or send a new request.'
    super({ kind: 'unexpected', reason: 'input', raisedByClient: true, outcomeUnknown: true,
      problem: { code: 'client.unresolved-function-attempt', detail } })
    this.name = 'UnresolvedFunctionAttemptError'
    this.message = detail
  }
}

export interface FunctionAttemptResult {
  ok: boolean
  /** HTTP status, or zero when no HTTP status is visible. */
  status: number
  data: unknown
  problem?: Readonly<Record<string, unknown>>
  /** Empty when the service has not assigned a call ID. */
  callId: string
  outcomeUnknown: boolean
  /** The original answer was a redirect. A browser-filtered one has status zero. */
  redirect?: true
  /** Present only when the session's own identity endpoint also returns 401. */
  signedOut?: true
}

// The headers the invoker or the session service sets on a function call, which a page cannot.
const invokerHeaders = ['authorization', 'cookie', 'idempotency-key', registryClientHeader.name.toLowerCase(), ...pageSourceHeaders]
const functionPathPattern = /^\/api\/functions\/[a-z][a-z0-9_-]{0,63}$/u
const functionCallTimeoutMs = 65_000
const readMethods = ['GET', 'HEAD']
const fetchNormalizedMethods = [...readMethods, 'DELETE', 'OPTIONS', 'POST', 'PUT']
const functionProblemBase = 'https://id.registrystack.org/problems/registry-platform/function/'
// A call ID as the session service or the preview gateway writes one: 32 lower-case hex, or none.
const callIdPattern = /^[0-9a-f]{32}$/u
const answerCallId = (headers: Headers | undefined): string | undefined => {
  const value = headers?.get(functionCallHeaders.id)
  return value != null && callIdPattern.test(value) ? value : undefined
}

interface FunctionAttempt {
  url: URL
  method: string
  headers: Headers
  body: RequestBody | FormData | URLSearchParams | undefined
  budget: number
  signal: AbortSignal | undefined
  limit: number
  fetcher: typeof globalThis.fetch
  mayWrite: boolean
  idempotencyKey: string | undefined
}

async function digestFunctionBody(bytes: BufferSource): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  return btoa(String.fromCharCode(...digest))
}

async function functionBodyFingerprint(request: FunctionAttempt, body: NonNullable<FunctionAttempt['body']>): Promise<string> {
  const { headers } = request
  const utf8 = new TextEncoder()
  if (body instanceof FormData) {
    // Fetch chooses a multipart boundary on each send. Bind the ordered fields, file metadata
    // and file contents instead, and send a snapshot that cannot change during hashing.
    const snapshot = new FormData()
    for (const [name, value] of body) snapshot.append(name, value)
    request.body = snapshot
    const fields = []
    for (const [name, value] of snapshot) {
      fields.push(typeof value === 'string' ? [name, value] :
        [name, value.name, value.type, await digestFunctionBody(await value.arrayBuffer())])
    }
    return 'multipart:' + await digestFunctionBody(utf8.encode(JSON.stringify([headers.get('content-type'), fields])))
  }
  if (body instanceof URLSearchParams) request.body = new URLSearchParams(body)
  const bytes = body instanceof Blob ? await body.arrayBuffer() :
    body instanceof Uint8Array ? body : utf8.encode(body.toString())
  const type = headers.get('content-type') ??
    (body instanceof Blob ? body.type : body instanceof URLSearchParams ? 'application/x-www-form-urlencoded;charset=UTF-8' : '')
  return JSON.stringify([type, await digestFunctionBody(bytes)])
}

function functionProblemWithOutcome(problem: Record<string, unknown> | undefined, outcomeUnknown: boolean) {
  return outcomeUnknown && problem && problem.outcomeUnknown !== true ? { ...problem, outcomeUnknown: true } : problem
}

/** One attempt of a page's function call, read as the page client reads its own calls. */
async function invokeOnce(attempt: FunctionAttempt, noteOutcomeMarker?: () => void): Promise<FunctionAnswer> {
  const { url, method, headers, body, budget, signal: callerSignal, limit, fetcher, mayWrite, idempotencyKey } = attempt
  const deadline = new AbortController()
  const timer = setTimeout(() => deadline.abort(), budget)
  const signal = callerSignal ? AbortSignal.any([deadline.signal, callerSignal]) : deadline.signal
  let response: Response | undefined
  let raw: Uint8Array | undefined
  let dispatched = false
  let markedOutcomeUnknown: boolean | undefined
  let stage: ErrorReason = 'network'
  const failure = (kind: ErrorKind, reason: ErrorReason, notForwarded = false, problem?: Record<string, unknown>,
      functionOutcome?: boolean) => {
    const status = response?.status
    const outcomeUnknown = markedOutcomeUnknown ?? functionOutcome ?? (!notForwarded && dispatched && (
      status === undefined || status === 0 || status >= 200 && status < 300 || !mayWrite && reason === 'network' ||
      mayWrite && (status >= 500 ||
        (reason === 'timeout' || reason === 'aborted') && (status < 400 || status >= 500))))
    return new RegistryError({
      kind: outcomeUnknown ? 'unreachable' : kind,
      reason: outcomeUnknown && reason === 'sign-in-expired' ? 'status' : reason,
      status: status === 0 ? undefined : status, raw, problem: functionProblemWithOutcome(problem, outcomeUnknown),
      idempotencyKey, callId: answerCallId(response?.headers),
      retryAfterSeconds: retryAfter(response?.headers.get('retry-after') ?? null),
      outcomeUnknown,
    })
  }
  try {
    signal.throwIfAborted()
    dispatched = true
    response = await abortable(fetcher(url, {
      method, headers, body, redirect: 'manual', credentials: 'same-origin', signal,
    }), signal)
    const markedOutcome = markedFunctionOutcome(response.headers.get(functionOutcomeHeader))
    const markedUnknown = markedOutcome === 'unknown'
    if (markedUnknown) {
      markedOutcomeUnknown = true
      noteOutcomeMarker?.()
    }
    const { status } = response
    const answeredUrl = response.url ? new URL(response.url) : undefined
    if (response.redirected || (answeredUrl && (
      answeredUrl.origin !== url.origin || answeredUrl.pathname !== url.pathname || answeredUrl.search !== url.search))) {
      void response.body?.cancel().catch(() => undefined)
      throw failure('unexpected', 'status', false, undefined, mayWrite)
    }
    // Only the original answer can confirm that the attempt did not write.
    if (markedOutcome === 'not-written') markedOutcomeUnknown = false
    if (!markedUnknown && (response.type === 'opaqueredirect' || status >= 300 && status < 400)) {
      void response.body?.cancel().catch(() => undefined)
      return { status, headers: response.headers, data: undefined, idempotencyKey, callId: answerCallId(response.headers), redirect: true }
    }
    raw = await readBytes(response, limit, signal)
    const media = mediaType(response.headers.get('content-type'))
    const session = sessionFailure(raw, media, response.headers, response.status)
    if (session) throw failure(session.kind, session.reason, session.notForwarded, session.problem)
    if (markedUnknown || status < 200 || status >= 300) {
      let problem: Record<string, unknown> | undefined
      try {
        problem = parseProblem(raw, media)
      } catch (error) {
        // A problem with an integer JavaScript cannot hold is kept only as the raw answer.
        if (!(error instanceof UnsafeInteger)) throw error
      }
      const kind = status >= 500 || status === 0 ? 'unreachable' : status >= 400 && problem ? 'refused' : 'unexpected'
      const callId = answerCallId(response.headers)
      const functionOutcome = callId !== undefined && problem?.traceId === callId && problem.status === status
        && (problem.outcomeUnknown === true || (
          problem.outcomeUnknown === false
          && typeof problem.code === 'string' && /^[a-z0-9][a-z0-9_.-]{0,127}$/u.test(problem.code)
          && problem.type === functionProblemBase + problem.code.replace(/^function[.]/u, '')))
        ? problem.outcomeUnknown : undefined
      throw failure(kind, status === 412 ? 'stale' : 'status', false, problem, functionOutcome)
    }
    stage = 'schema'
    let data: unknown
    if (raw.length === 0) data = undefined
    else if (isJsonMedia(media)) data = decodeJson(raw)
    else if (media.startsWith('text/')) data = decoder.decode(raw)
    else data = { bytes: raw, mediaType: media } satisfies WireBytes
    return { status, headers: response.headers, data, idempotencyKey, callId: answerCallId(response.headers) }
  } catch (error) {
    if (error instanceof RegistryError) throw error
    const reason = deadline.signal.aborted ? 'timeout' : callerSignal?.aborted ? 'aborted'
      : error instanceof AnswerTooLarge ? 'too-large' : error instanceof UnsafeInteger ? 'unsafe-integer' : stage
    const unreachable = ['network', 'timeout', 'aborted'].includes(reason) || (response?.status ?? 0) >= 500
    throw failure(unreachable ? 'unreachable' : 'unexpected', reason)
  } finally {
    clearTimeout(timer)
  }
}

function isFunctionProblem(error: RegistryError, code: string, status: number): boolean {
  return error.status === status && error.code === 'function.' + code
    && error.problem?.status === status && error.problem.type === functionProblemBase + code
    && error.callId !== undefined && error.problem.traceId === error.callId
}

async function runPageAttempt(attempt: FunctionAttempt): Promise<FunctionAttemptResult> {
  const deadline = performance.now() + attempt.budget
  let markedUnknown = false
  const send = async (budget: number) => {
    try {
      return await invokeOnce({ ...attempt, budget }, () => { markedUnknown = true })
    } catch (error) {
      if (error instanceof RegistryError) return error
      throw error
    }
  }
  let answer = await send(attempt.budget)
  const firstOutcomeUnknown = answer instanceof RegistryError && answer.outcomeUnknown
  if (answer instanceof RegistryError) {
    const notStarted = isFunctionProblem(answer, 'not-started', 503) && answer.problem?.outcomeUnknown === false
    const sessionBusy = answer.reason === 'busy' && answer.retryAfterSeconds !== undefined
    const refusedBeforeDispatch = !answer.outcomeUnknown && (notStarted || sessionBusy)
    const readInterrupted = !attempt.mayWrite && answer.reason === 'network' && !markedUnknown
    if ((refusedBeforeDispatch || readInterrupted) && !attempt.signal?.aborted) {
      const delay = refusedBeforeDispatch ? Math.min((answer.retryAfterSeconds ?? 0) * 1000, longestBusyWaitMs) : 0
      if (Math.floor(deadline - performance.now()) > delay) {
        try {
          if (delay) await pause(delay, attempt.signal)
          const left = Math.floor(deadline - performance.now())
          if (left > 0 && !attempt.signal?.aborted) answer = await send(left)
        } catch (error) {
          if (!attempt.signal?.aborted) throw error
        }
      }
    }
  }
  if (!(answer instanceof RegistryError)) {
    return { ok: true, status: answer.status, data: answer.data, callId: answer.callId ?? '', outcomeUnknown: false,
      ...(answer.redirect && { redirect: true as const }) }
  }
  // A refusal on the retry only describes that send. A successful replay settles the first.
  const outcomeUnknown = firstOutcomeUnknown || answer.outcomeUnknown
  const expired = answer.reason === 'sign-in-expired' || isFunctionProblem(answer, 'sign-in-expired', 401)
  let signedOut = false
  const left = Math.floor(deadline - performance.now())
  if (!outcomeUnknown && expired && left > 0 && !attempt.signal?.aborted) {
    try {
      const timeout = AbortSignal.timeout(left)
      const signal = attempt.signal ? AbortSignal.any([timeout, attempt.signal]) : timeout
      const me = await abortable(attempt.fetcher(new URL('/session/me', attempt.url), {
        method: 'GET', credentials: 'same-origin', redirect: 'manual', signal,
        headers: { [registryClientHeader.name]: registryClientHeader.value },
      }), signal)
      signedOut = me.status === 401
      void me.body?.cancel().catch(() => undefined)
    } catch {
      // The identity service could not confirm that the person signed out.
      signedOut = false
    }
  }
  const problem = functionProblemWithOutcome(answer.problem, outcomeUnknown)
  return {
    ok: false, status: answer.status ?? 0, data: undefined, callId: answer.callId ?? '',
    ...(problem && { problem }), ...(signedOut && { signedOut: true as const }),
    outcomeUnknown,
  }
}

/**
 * Calls a service's functions from its page, on the page's own origin, as the page client calls its
 * products: with the page header and the page's same-origin cookies, never a token. The session
 * service's own answers read as they do for the page client, so an expired sign-in fails with
 * `sign-in-expired` and a busy service with `busy`. A call the session service answers busy, with a
 * Retry-After, is tried once more, under the same idempotency key, because it was not sent on.
 * Each `invoke` of a call that may write gets a new key unless it names one.
 */
export function createFunctionInvoker<Name extends string>(paths: Readonly<Record<Name, string>>,
    options: FunctionInvokerOptions = {}): FunctionInvoker<Name> {
  const known = new Map<string, string>()
  for (const [name, path] of Object.entries<string>(paths)) {
    if (typeof path !== 'string' || !functionPathPattern.test(path)) {
      throw new TypeError("A function invoker calls only the page's own paths, /api/functions/NAME")
    }
    known.set(name, path)
  }
  const timeout = options.timeoutMs ?? functionCallTimeoutMs
  const limit = options.maxResponseBytes ?? 8 * 1024 * 1024
  if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > longestTimer
      || !Number.isSafeInteger(limit) || limit < 1) throw new RangeError('Invalid function invoker bounds')
  const prepare = (name: Name, call: FunctionCallOptions, includeKey = true): FunctionAttempt => {
    const base = known.get(name)
    if (base === undefined) throw new TypeError('Unknown function: ' + name)
    const page = (globalThis as { location?: { origin?: unknown } }).location?.origin
    if (typeof page !== 'string') throw new TypeError('The function invoker makes its calls from a page')
    // A path below the function: segments that are not empty, `.` or `..`, and an optional query.
    const below = call.path ?? ''
    const [belowPath = ''] = typeof below === 'string' ? below.split('?', 1) : []
    if (typeof below !== 'string' || !/^(?:\/[^?#\\]*)?(?:\?[^#]*)?$/u.test(below)
        || belowPath.split('/').slice(1).some(part => part === '' || /^(?:\.|%2e){1,2}$/iu.test(part))) {
      throw new TypeError('A function call names a path below its function')
    }
    const url = new URL(base + below, page)
    if (url.origin !== page || url.pathname !== base && !url.pathname.startsWith(base + '/')) {
      throw new TypeError('A function call names a path below its function')
    }
    if (call.query instanceof URLSearchParams) {
      for (const [key, value] of call.query) url.searchParams.append(key, value)
    } else {
      for (const [key, value] of Object.entries(call.query ?? {})) {
        if (value !== undefined) url.searchParams.append(key, String(value))
      }
    }
    const method = call.method ?? 'POST'
    const mayWrite = !readMethods.includes(method.toUpperCase())
    const headers = new Headers()
    for (const [key, value] of Object.entries(call.headers ?? {})) {
      const lower = key.toLowerCase()
      if (invokerHeaders.includes(lower) || lower.startsWith('registry-call-')) {
        throw new TypeError('A page function call cannot send ' + key)
      }
      if (value !== undefined) headers.set(key, value)
    }
    headers.set(registryClientHeader.name, registryClientHeader.value)
    const idempotencyKey = includeKey ? call.idempotencyKey ?? (mayWrite ? crypto.randomUUID() : undefined) : undefined
    if (idempotencyKey !== undefined && (typeof idempotencyKey !== 'string' || !/^[\x21-\x7e]{1,255}$/u.test(idempotencyKey))) {
      throw new TypeError('Invalid idempotency key')
    }
    if (idempotencyKey !== undefined) headers.set('idempotency-key', idempotencyKey)
    let body: FunctionAttempt['body']
    if (call.body !== undefined) {
      if (!mayWrite) throw new TypeError('A ' + method + ' function call has no body')
      if (call.body instanceof FormData || call.body instanceof URLSearchParams || call.body instanceof Blob) body = call.body
      else if (call.body instanceof Uint8Array) body = Uint8Array.from(call.body)
      else {
        body = JSON.stringify(call.body)
        headers.set('content-type', 'application/json')
      }
    }
    const fetcher = options.fetch ?? globalThis.fetch
    return { url, method, headers, body, budget: timeout, signal: call.signal, limit, fetcher, mayWrite, idempotencyKey }
  }
  return {
    attempt(name) {
      if (!known.has(name)) throw new TypeError('Unknown function: ' + name)
      const attempts = new Map<string, {
        key: string
        bodyHash: string | undefined
        active: number
        unresolved: boolean
        uncertain: boolean
        succeeded: boolean
      }>()
      return async (call = {}) => {
        const request = prepare(name, call, false)
        const upper = request.method.toUpperCase()
        const method = fetchNormalizedMethods.includes(upper) ? upper : request.method
        const identity = JSON.stringify([method, request.url.pathname + request.url.search])
        const bodyHash = request.body === undefined ? undefined : await functionBodyFingerprint(request, request.body)
        const previous = attempts.get(identity)
        const abandon = call.abandonUnresolved === true
        if (previous && (abandon ? previous.active > 0 : previous.bodyHash !== bodyHash)) {
          throw new UnresolvedFunctionAttemptError(previous.active > 0)
        }
        const state = (abandon ? undefined : previous) ?? {
          key: crypto.randomUUID(), bodyHash, active: 0, unresolved: false, uncertain: false, succeeded: false,
        }
        attempts.set(identity, state)
        request.idempotencyKey = state.key
        request.headers.set('idempotency-key', state.key)
        state.active++
        let uncertain = true
        let succeeded = false
        try {
          const answer = await runPageAttempt(request)
          uncertain = answer.outcomeUnknown
          succeeded = answer.ok
          return answer
        } finally {
          state.uncertain ||= uncertain
          state.succeeded ||= succeeded
          if (--state.active === 0) {
            // Only a successful replay can settle a previous uncertain write.
            if (state.uncertain || state.unresolved && !state.succeeded) {
              state.unresolved = true
              state.uncertain = false
              state.succeeded = false
            } else {
              attempts.delete(identity)
            }
          }
        }
      }
    },
    async invoke(name, call = {}) {
      const request = prepare(name, call)
      const attempt = (budget = timeout) => invokeOnce({ ...request, budget })
      // Retried only when nothing was sent on, so the same key is safe for a write too.
      return onceMoreWhenBusy(attempt, performance.now() + timeout, call.signal, error => !error.outcomeUnknown)
    },
  }
}

export interface Page<T> { items: T[]; nextCursor: string | null }

/** A BReg list page. `count` is there when the call asked for it and the profile allows it. */
export interface ListPage<T> extends Page<T> { count?: number }

export type FilterOperator = 'equals' | 'in' | 'range' | 'is-null' | 'is-not-null' | 'prefix' | 'contains' | 'within'
type Scalar = string | number | boolean
type DomainField<Row, F extends string> = Row extends { domainData?: infer D }
  ? D extends object ? F extends keyof D ? D[F] : unknown : unknown
  : unknown
/** The value a filter compares a Record property with, from the row type where it declares one. */
export type FieldValue<Row, F extends string> = [Extract<NonNullable<DomainField<Row, F>>, Scalar>] extends [never]
  ? Scalar : Extract<NonNullable<DomainField<Row, F>>, Scalar>
export interface Range<V> { gt?: V; ge?: V; lt?: V; le?: V }
/** The filter forms a query profile allows for one property. */
export type Filter<V, Op extends FilterOperator> =
  | ('equals' extends Op ? V : never)
  | ('in' extends Op ? readonly V[] : never)
  | ('range' extends Op ? Range<V> : never)
  | ('prefix' extends Op ? { startsWith: string } : never)
  | ('contains' extends Op ? { contains: string } : never)
  | ('within' extends Op ? { within: string } : never)
  | ('is-null' extends Op ? { isNull: true } : never)
  | ('is-not-null' extends Op ? { isNull: false } : never)

export interface RequiredFilterAlternative {
  fields: string[]
  minimumLength?: number
}

export interface ListProfileRules {
  maximumPageSize: number
  allowCount: boolean
  selectable: string[]
  filterable: Record<string, FilterOperator[]>
  sortable: Record<string, Array<'asc' | 'desc'>>
  requiredFilters?: RequiredFilterAlternative[]
}
export interface ListRules {
  accessProfileParameter: boolean
  requiresAccessProfile?: boolean
  paginationParameters?: { size: 'limit'; cursor: 'cursor' }
  profiles: Record<string, ListProfileRules>
  recordProperties?: readonly string[]
}
export interface ListRequest extends CallOptions {
  accessProfile?: string
  where?: object
  orderBy?: string
  select?: readonly string[]
  count?: boolean
  limit?: number
  top?: number
}

const rangeKeys = ['gt', 'ge', 'lt', 'le'] as const
const maximumInValues = 100

function scalarLength(value: string): number {
  let count = 0
  for (const _ of value) count++
  return count
}

function filterLiteral(value: unknown): string {
  if (typeof value === 'string') return "'" + value.replaceAll("'", "''") + "'"
  if (typeof value === 'boolean') return String(value)
  if (typeof value === 'number' && /^-?\d+(?:\.\d+)?$/u.test(String(value))) return String(value)
  throw new TypeError('Filter values must be strings, booleans or plain decimal numbers')
}

function predicate(property: string, value: unknown): [FilterOperator, string[]] {
  if (value === null) throw new TypeError('Use isNull to filter on a missing value')
  if (Array.isArray(value)) {
    if (value.length < 1 || value.length > maximumInValues) throw new TypeError('An in filter needs 1 to 100 values')
    return ['in', [property + ' in (' + value.map(filterLiteral).join(',') + ')']]
  }
  if (typeof value !== 'object') return ['equals', [property + ' eq ' + filterLiteral(value)]]
  const entry = value as Record<string, unknown>
  const keys = Object.keys(entry).filter(key => entry[key] !== undefined)
  const only = keys.length === 1 ? keys[0] : undefined
  if (only === 'startsWith' && typeof entry.startsWith === 'string') {
    return ['prefix', ['startswith(' + property + ',' + filterLiteral(entry.startsWith) + ')']]
  }
  if (only === 'contains' && typeof entry.contains === 'string') {
    return ['contains', ['contains(' + property + ',' + filterLiteral(entry.contains) + ')']]
  }
  if (only === 'within' && typeof entry.within === 'string') {
    return ['within', ['within(' + property + ',' + filterLiteral(entry.within) + ')']]
  }
  if (only === 'isNull' && typeof entry.isNull === 'boolean') {
    return [entry.isNull ? 'is-null' : 'is-not-null', [property + (entry.isNull ? ' eq null' : ' ne null')]]
  }
  if (keys.length && keys.every(key => (rangeKeys as readonly string[]).includes(key))) {
    return ['range', rangeKeys.filter(key => keys.includes(key)).map(key => property + ' ' + key + ' ' + filterLiteral(entry[key]))]
  }
  throw new TypeError('A filter is a value, a list of values, or one of startsWith, contains, within, isNull, gt, ge, lt and le')
}

/**
 * Builds a BReg list query from typed options and the operation's query profiles, and
 * refuses what the profile does not allow before anything is sent. A message names a
 * property or profile only when the contract declares it, never a filter value. With a
 * cursor, the query is the access profile and the cursor, because the cursor carries the
 * rest.
 */
export function listQuery(rules: ListRules, options: ListRequest, cursor?: string, defaultProfile?: string): Record<string, string | number | boolean> {
  const chosen = rules.accessProfileParameter && options.accessProfile === undefined
    ? defaultProfile : options.accessProfile
  const names = Object.keys(rules.profiles)
  if (chosen !== undefined && !rules.accessProfileParameter) throw new TypeError('This list takes no access profile')
  if (chosen === undefined && (rules.requiresAccessProfile || names.length !== 1)) throw new TypeError('This list needs an access profile')
  const name = chosen ?? names[0]!
  if (typeof name !== 'string' || !Object.hasOwn(rules.profiles, name)) {
    throw new TypeError(chosen !== undefined && options.accessProfile === undefined
      ? "The client's default access profile is not one this record type publishes, so name one on the call." : 'Unknown access profile')
  }
  const profile = rules.profiles[name]!
  const under = ' under profile `' + name + '`'
  const known = (property: unknown) => typeof property === 'string' && (Object.hasOwn(profile.filterable, property)
    || Object.hasOwn(profile.sortable, property) || profile.selectable.includes(property)
    || rules.recordProperties?.includes(property))
  const label = (property: unknown) => known(property) ? '`' + String(property) + '`' : 'A property'
  const query: Record<string, string | number | boolean> = {}
  if (chosen !== undefined) query.accessProfile = chosen
  if (cursor !== undefined) return { ...query, [rules.paginationParameters?.cursor ?? '$skiptoken']: cursor }

  const where = options.where ?? {}
  if (typeof where !== 'object' || where === null || Array.isArray(where)) throw new TypeError('`where` must be an object')
  const predicates: string[] = []
  const equalities = new Map<string, number>()
  for (const [property, value] of Object.entries(where)) {
    if (value === undefined) continue
    if (!Object.hasOwn(profile.filterable, property)) throw new TypeError(label(property) + ' cannot be filtered' + under)
    const [operator, text] = predicate(property, value)
    if (!profile.filterable[property]!.includes(operator)) {
      throw new TypeError(label(property) + ' cannot be filtered with ' + operator + under)
    }
    if (operator === 'equals') equalities.set(property, scalarLength(String(value)))
    predicates.push(...text)
  }
  const required = profile.requiredFilters
  if (required?.length && !required.some(alternative => {
    const minimum = alternative.minimumLength ?? 0
    return alternative.fields.every(property => {
      const length = equalities.get(property)
      return length !== undefined && length >= minimum
    })
  })) {
    throw new TypeError('Profile `' + name + '` lists only with an equality filter on ' +
      required.map(alternative => {
        const fields = alternative.fields.map(property => '`' + property + '`').join(' and ')
        return alternative.minimumLength === undefined
          ? fields
          : fields + ' (at least ' + alternative.minimumLength + (alternative.minimumLength === 1 ? ' character' : ' characters') + ')'
      }).join(', or on '))
  }
  if (predicates.length) query.$filter = predicates.join(' and ')

  if (options.orderBy !== undefined) {
    const match = typeof options.orderBy === 'string' ? /^([^ ]+)(?: (desc))?$/u.exec(options.orderBy) : null
    const property = match?.[1]
    const direction = match?.[2] ?? 'asc'
    if (!property || !Object.hasOwn(profile.sortable, property) || !profile.sortable[property]!.includes(direction as 'asc' | 'desc')) {
      throw new TypeError(label(property) + ' cannot be sorted that way' + under)
    }
    query.$orderby = options.orderBy
  }
  if (options.select !== undefined) {
    if (!Array.isArray(options.select) || !options.select.length) throw new TypeError('`select` needs at least one property')
    for (const property of options.select) {
      if (typeof property !== 'string' || !profile.selectable.includes(property)) {
        throw new TypeError(label(property) + ' cannot be selected' + under)
      }
    }
    if (new Set(options.select).size !== options.select.length) throw new TypeError('`select` names a property twice')
    query.$select = options.select.join(',')
  }
  const sizeOption = rules.paginationParameters?.size ?? 'top'
  const retiredSizeOption = sizeOption === 'limit' ? 'top' : 'limit'
  if (options[retiredSizeOption] !== undefined) {
    throw new TypeError('This list takes `' + sizeOption + '` for page size')
  }
  const pageSize = options[sizeOption]
  if (pageSize !== undefined) {
    if (!Number.isSafeInteger(pageSize) || pageSize < 1 || pageSize > profile.maximumPageSize) {
      throw new TypeError('`' + sizeOption + '` must be a whole number from 1 to ' + profile.maximumPageSize + under)
    }
    query[rules.paginationParameters?.size ?? '$top'] = pageSize
  }
  if (options.count !== undefined) {
    if (typeof options.count !== 'boolean') throw new TypeError('`count` must be true or false')
    if (options.count && !profile.allowCount) throw new TypeError('Profile `' + name + '` does not allow count')
    query.$count = options.count
  }
  return query
}

export function listPage<T>(data: { items: T[]; pageInfo: { nextCursor?: string | null }; count?: number }): ListPage<T> {
  const page: ListPage<T> = { items: data.items, nextCursor: data.pageInfo.nextCursor ?? null }
  if (typeof data.count === 'number') page.count = data.count
  return page
}

/**
 * Walks cursor pages. A failed load rejects that `next()` call and leaves the walk
 * where it was, so the next call loads the same cursor again. A repeated cursor or
 * the page cap ends the walk after a RangeError.
 */
export function pages<T>(
  load: (cursor?: string) => Promise<Page<T>>, cap = 100,
): AsyncIterableIterator<Page<T>, void, undefined> {
  if (!Number.isSafeInteger(cap) || cap < 1) throw new RangeError('Invalid page cap')
  let cursor: string | undefined
  const seen = new Set<string>()
  let index = 0
  let done = false
  let tail: Promise<unknown> = Promise.resolve()
  async function step(): Promise<IteratorResult<Page<T>, void>> {
    if (done) return { done: true, value: undefined }
    if (index >= cap) {
      done = true
      throw new RangeError('Page cap reached')
    }
    const page = await load(cursor)
    if (page.nextCursor && seen.has(page.nextCursor)) {
      done = true
      throw new RangeError('Page cursor repeated')
    }
    index++
    if (page.nextCursor) {
      cursor = page.nextCursor
      seen.add(cursor)
    } else done = true
    return { done: false, value: page }
  }
  const walk: AsyncIterableIterator<Page<T>, void, undefined> = {
    next() {
      const result = tail.then(step, step)
      tail = result.catch(() => undefined)
      return result
    },
    return() {
      done = true
      return Promise.resolve({ done: true, value: undefined })
    },
    throw(error: unknown) {
      done = true
      return Promise.reject(error)
    },
    [Symbol.asyncIterator]() { return walk },
  }
  return walk
}

export async function allPages<T>(load: (cursor?: string) => Promise<Page<T>>, cap = 100): Promise<T[]> {
  const items: T[] = []
  for await (const page of pages(load, cap)) {
    for (const item of page.items) items.push(item)
  }
  return items
}

export interface DescribeOptions {
  /**
   * The label each guard declares in the project contract, keyed by its `guardReason`.
   * Only these constants are shown for a refused guard.
   */
  guardLabels?: Readonly<Record<string, string>>
  /** Replaces a default sentence by its key in the words table. */
  clientSentences?: Readonly<Record<string, string>>
}

/** One sentence per `can.*` reason. Part of the one words table, `clientSentences`. */
export const availabilityMessages: Readonly<Record<string, string>> = {
  'not-offered': 'This is not offered for this application.',
  'not-needed': 'This application does not need to be updated to a new form.',
  rebase: 'The form for this application has changed. Update it to the current form, then send it again.',
  'not-awaiting-party': 'This can only be done while the application is waiting for the applicant.',
  'pending-review': 'This is waiting for review.',
  'review-rejected': 'The review rejected this application.',
  'review-changes-requested': 'The reviewer asked for changes first.',
  'review-ended': 'The review has ended.',
  'stale-revision': 'This is no longer possible for this application.',
  'package-changed': 'The form for this application has changed. Update it to the current form first.',
  'package-changed-cancel': 'The form for this application has changed, and the application cannot be updated to it. It can only be cancelled.',
  'attachment-required': 'A required document is missing. Add it before sending.',
  'attachment-not-allowed': 'A document was added that is not needed for the answers given. Remove it before sending.',
  'attachment-document-type': 'A document does not say what kind of document it is. Add it again and choose the kind.',
  'rebase-refused': 'This application could not be applied as it stands. Update it to the current form, then send it again.',
  'dependency-outage': 'A service this depends on is unavailable. Try again later.',
  'invalid-input': 'This application needs corrections first.',
  'already-applied': 'This application has already been applied.',
}

const availableSentence = 'Available.'
const configurationSentence = 'This page is not set up correctly for this request.'
const developerSentence = 'This page could not complete the request.'
const unexpectedAnswerSentence = 'The answer was not what this page expected, so this page stopped for safety.'
const documentUnusableSentence = 'This document cannot be used.'

export const clientFallbackSentence = 'The request could not be completed from this page.'

/**
 * The sentence a person reads for each `client.` code the client raises itself, with the `can.*` reasons, the two
 * sentences for an offered or an unavailable step and the one for a direct change that needs a Proposal. This is the one table a programme replaces with its own language,
 * through `DescribeOptions.clientSentences`, and passes to `proposalCommands` as well.
 */
export const clientSentences: Readonly<Record<string, string>> = {
  ...availabilityMessages,
  'client.page-access-refused': 'You are signed in, but this page is not available to your account.',
  available: availableSentence,
  'availability.available': availableSentence,
  unavailable: 'This is not available right now.',
  'availability.guard-not-satisfied': 'The action is not possible in the current state.',
  'availability.proposal-required': 'This change cannot be made directly, so submit it as an application instead.',
  'availability.input-required': 'Complete the required fields to check whether this action is available.',
  'availability.not-disclosed': 'It is unclear whether this action is available.',
  'availability.input-rule-failed': 'Some values are not accepted for this action, so check them.',
  'availability.plan-refused': 'The action would be refused.',
  'availability.record-rule-failed': 'The result would break a rule for this record.',
  'availability.outside-boundary': 'This action is not available to you for this record.',
  'availability.external-call': 'Whether this action is available is known only when it runs.',
  'availability.dry-run': 'Whether this action is available is known only when it runs.',
  'proposal.status.draft': 'Draft.',
  'proposal.status.awaiting-party': 'Waiting for the applicant.',
  'proposal.status.in-review': 'Under review.',
  'proposal.status.approved': 'Approved.',
  'proposal.status.processing': 'Being processed.',
  'proposal.status.applied': 'Applied.',
  'proposal.status.rejected': 'Rejected.',
  'proposal.status.cancelled': 'Cancelled.',
  'client.fallback': clientFallbackSentence,
  'client.file-type': 'This kind of file is not accepted here, so choose another file.',
  'client.file-too-large': 'This file is too large, so choose a smaller file.',
  'client.document-type': 'Choose which kind of document this file is.',
  'client.content-digest': 'The file received does not match the one stored, so it was not opened. Try again.',
  'client.command-unavailable': 'This step is not available for this application now.',
  'client.action-unavailable': 'This action is not available for this document.',
  'client.link-operation': unexpectedAnswerSentence,
  'client.upload-path': unexpectedAnswerSentence,
  'client.stale-copy': 'This application changed elsewhere. Reload it and try again.',
  'client.read-after-write': 'Your change was saved, but this page could not refresh. Reload it to see the latest version.',
  'client.inputs-not-readable': 'This page cannot change these answers.',
  'client.browser-only': developerSentence,
  'client.document-not-ready': 'This document is not ready yet. Try again shortly.',
  'client.wait-timeout': 'This document could not be checked in time. Try again shortly.',
  'client.document-rejected': documentUnusableSentence,
  'client.document-suspended': documentUnusableSentence,
  'client.document-erasure-pending': documentUnusableSentence,
  'client.document-erased': documentUnusableSentence,
  // Raised only by a page that is set up wrongly.
  'client.action-id': configurationSentence,
  'client.unknown-operation': configurationSentence,
  'client.unknown-slot': configurationSentence,
  'client.unknown-policy': configurationSentence,
  // Raised only by a bad option from the page.
  'client.invalid-interval': developerSentence,
  'client.invalid-timeout': developerSentence,
}

/** The `availabilityMessages` key for a served reason. A changed form that names Cancel cannot be updated any more. */
export function availabilityKey(reason: unknown, recovery: unknown): string | undefined {
  if (typeof reason !== 'string' || !Object.hasOwn(availabilityMessages, reason)) return undefined
  return reason === 'package-changed' && recovery === 'cancel' ? 'package-changed-cancel' : reason
}

/**
 * The sentence for `key`: the programme's own non-empty replacement, else the default table. A key the table lacks gets
 * the fallback sentence, which the programme may replace under `client.fallback`.
 */
export function sentence(key: string, options: DescribeOptions = {}): string {
  const replacement = (name: string): string | undefined => {
    const replaced = options.clientSentences
    const own = replaced && Object.hasOwn(replaced, name) ? replaced[name] : undefined
    return typeof own === 'string' && own !== '' ? own : undefined
  }
  return replacement(key) ?? (Object.hasOwn(clientSentences, key) ? clientSentences[key]! : replacement('client.fallback') ?? clientFallbackSentence)
}

export interface ActionAvailability<Input extends string = string> {
  available: boolean | null
  reason: string
  missingInputs?: Input[]
  guardReason?: string
}

function guardLabel(reason: unknown, options: DescribeOptions): string | undefined {
  const labels = options.guardLabels
  const label = typeof reason === 'string' && labels && Object.hasOwn(labels, reason) ? labels[reason] : undefined
  return typeof label === 'string' && label !== '' ? label : undefined
}

export function actionAvailability<Input extends string>(
  answer: { available: boolean | null; reason?: string; code?: string; missingInputs?: Input[] },
  options: DescribeOptions,
): ActionAvailability<Input> {
  const { available, missingInputs } = answer
  // The register names a refused guard in `code`, which other refusals use for their own codes.
  const guardReason = answer.reason === 'guard-not-satisfied' ? answer.code : undefined
  return {
    available,
    reason: guardLabel(guardReason, options) ?? sentence('availability.' + (available ? 'available' : answer.reason), options),
    ...(missingInputs === undefined ? {} : { missingInputs }),
    ...(guardReason === undefined ? {} : { guardReason }),
  }
}

const unreadable = 'The registry sent an answer that could not be read.'
const notBuilt = 'The request could not be built from the given values.'

/**
 * One fixed sentence a person can read, chosen by the failure's reason and status, or by
 * the `client.` code of an error the client raised itself. It never repeats text from an
 * answer or from an error's `detail`, which stays on the error for developers. For a refused
 * guard it shows the label the caller supplies for that guard's reason.
 */
export function describeError(error: unknown, options: DescribeOptions = {}): string {
  if (!(error instanceof RegistryError)) {
    return error instanceof TypeError ? notBuilt : 'Something went wrong.'
  }
  if (error.raisedByClient && error.code?.startsWith('client.')) {
    // A step the register no longer offers shows the sentence for the served reason when it is one of the fixed
    // availability reasons. Any other reason, and any `client.` key, keeps the step's own sentence.
    const served = error.code === 'client.command-unavailable' ? error.problem : undefined
    return sentence(availabilityKey(served?.['reason'], served?.['recovery']) ?? error.code, options)
  }
  if (error.outcomeUnknown) return 'The change may or may not have been made, so check before trying again.'
  if (error.kind === 'refused' && error.code === 'action.guard-failed') {
    return guardLabel(error.problem?.guardReason, options) ?? sentence('availability.guard-not-satisfied', options)
  }
  if (error.kind === 'refused' && error.code === 'mutation.proposal-required') {
    return sentence('availability.proposal-required', options)
  }
  switch (error.reason) {
    case 'configuration':
      return error.status === 401 && error.code === 'authentication.refused'
        ? sentence('client.page-access-refused', options)
        : 'This service is not available from this page right now, so try again later.'
    case 'sign-in-expired': return 'Your sign-in has ended, so sign in again.'
    case 'busy': return 'The service is busy or unavailable, so try again shortly.'
    case 'stale': return 'The item changed since it was loaded, so reload it and try again.'
    case 'token': return 'Your credentials could not be obtained, so sign in again.'
    case 'input': return notBuilt
    case 'timeout': return 'The registry took too long to answer.'
    case 'aborted': return 'The request was cancelled.'
    case 'network': return 'The registry did not answer, so check the connection and try again.'
  }
  const status = error.status
  if (status === 401 && error.reason === 'too-large' && error.product) return unreadable
  if (status === undefined || status >= 200 && status < 300) return unreadable
  if (status >= 500) return 'The registry failed to complete the request, so try again later.'
  if (status === 401) return 'The registry refused your credentials, so sign in again.'
  if (status === 403) return 'You are not allowed to do this.'
  if (status === 404) return 'The requested item was not found.'
  if (status === 409 || status === 412 || status === 428) return 'The request conflicts with the current state, so reload and try again.'
  if (status === 429) return 'Too many requests were sent, so wait a moment and try again.'
  if (status === 400 || status === 422) return 'The registry found the request not valid.'
  return 'The registry sent an unexpected answer.'
}
