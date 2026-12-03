import { RegistryError } from './core.ts'

const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u
const strongTag = /^"[\x21\x23-\x7e]{1,254}"$/u
const maximumRequestBytes = 32_768
const bodyTooLarge = Symbol('body too large')

export interface HolderSubmission<Preparation extends object> {
  recordId: string
  ifMatch: string
  preparation: Preparation
}

export interface HolderCommand<Input extends object> {
  recordId: string
  ifMatch: string
  idempotencyKey: string
  input: Input
  signal: AbortSignal
}

/** Host-owned parsing and invocation for one generated BReg Action on one existing Record and its fixed access profile. */
export interface HolderTargetBinding<Preparation extends object, Input extends object> {
  kind: 'target'
  path: string
  preparationTimeoutMs: number
  parseSubmission: (body: unknown) => HolderSubmission<Preparation> | undefined
  parsePreparation: (body: unknown) => Input | undefined
  invoke: (credential: string, command: HolderCommand<Input>) => Promise<{ recordId: string }>
}

export interface HolderCreateSubmission<Preparation extends object> {
  preparation: Preparation
}

export interface HolderCreateCommand<Input extends object> {
  idempotencyKey: string
  input: Input
  signal: AbortSignal
}

/**
 * Host-owned parsing and invocation for one generated BReg Action that creates one new Record.
 * The submission names no target and no condition. Neither the page nor the function can name
 * the new Record's owner, as long as the host's preparation parser admits only the Action's
 * inputs: the Action's own plan and row boundaries then decide it. Bind it only to an Action that
 * inserts a Record. Bound to one that patches, BReg refuses the unconditioned patch under the
 * default `condition-required` concurrency, and the handler relays that refusal. Under
 * `current-revision` the patch commits with no condition and every answer is unresolved.
 */
export interface HolderCreateBinding<Preparation extends object, Input extends object> {
  kind: 'create'
  path: string
  preparationTimeoutMs: number
  parseSubmission: (body: unknown) => HolderCreateSubmission<Preparation> | undefined
  parsePreparation: (body: unknown) => Input | undefined
  /** Returns the Record the Action created and its revision, from the generated receipt. */
  invoke: (credential: string, command: HolderCreateCommand<Input>) => Promise<{ recordId: string; revision: number }>
}

export type HolderActionBinding<Preparation extends object, Input extends object> =
  HolderTargetBinding<Preparation, Input> | HolderCreateBinding<Preparation, Input>

/** Why the handler gave the answer it gave. */
export type HolderOutcomeClass =
  | 'succeeded'
  /** No bearer of the expected shape. */
  | 'unauthenticated'
  /** A route, method, attempt key, media type, size or submission outside the binding. */
  | 'request-refused'
  /** The preparation threw or rejected. */
  | 'preparation-failed'
  /** The preparation returned a value the host's preparation parser refused. */
  | 'preparation-refused'
  | 'preparation-deadline'
  /** The caller went away before dispatch; no Action call was made. */
  | 'cancelled'
  /** The product's own settled 4xx refusal. */
  | 'product-refused'
  /** The product may have acted; reconcile by the attempt key. */
  | 'unresolved'

/**
 * One answer, for an operator. It never carries a submitted or prepared value, a product
 * answer, or the caller's credential.
 */
export interface HolderOutcome {
  class: HolderOutcomeClass
  /** The lower-case attempt key, once the handler has read a valid one. */
  attemptKey: string | undefined
  /** The HTTP status the handler answered with. */
  status: number
}

export interface HolderActionOptions {
  /** Called once per answer. A hook that throws is logged and leaves the answer unchanged. */
  onOutcome?: (outcome: HolderOutcome) => void | PromiseLike<void>
}

function reply(body: object, status: number): Response {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } })
}

function unresolvedOutcome(status = 502): Response {
  return reply({
    code: 'holder-action.outcome-unresolved',
    message: 'The Action outcome is unconfirmed. Keep the original attempt.',
  }, status)
}

function parseJson(source: string): unknown {
  const value: unknown = JSON.parse(source, (_key, member: unknown) => {
    if (typeof member === 'number' &&
      (!Number.isFinite(member) || Number.isInteger(member) && !Number.isSafeInteger(member))) {
      throw new SyntaxError('Unsupported JSON number.')
    }
    return member
  })
  // On valid JSON, a quoted token followed by a colon is an object key.
  // Decode the key before comparing so Unicode escapes cannot hide duplicates.
  const objects: Set<string>[] = []
  for (const [token, quoted, colon] of source.matchAll(/("(?:[^"\\]|\\.)*")(\s*:)?|[{}]/gu)) {
    if (token === '{') objects.push(new Set())
    if (token === '}') objects.pop()
    if (quoted && colon) {
      const keys = objects.at(-1)!
      const key: string = JSON.parse(quoted)
      if (keys.has(key)) throw new SyntaxError('Duplicate JSON member.')
      keys.add(key)
    }
  }
  return value
}

async function readSubmission(request: Request): Promise<unknown> {
  if (!request.body) return undefined
  const reader = request.body.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let bytes = 0
  let body = ''
  try {
    for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
      bytes += chunk.value.byteLength
      if (bytes > maximumRequestBytes) {
        await reader.cancel()
        return bodyTooLarge
      }
      body += decoder.decode(chunk.value, { stream: true })
    }
    return parseJson(body + decoder.decode())
  } finally {
    reader.releaseLock()
  }
}

class PreparationDeadline extends Error {
  constructor() {
    super('The preparation deadline expired.')
  }
}

async function prepareInTime(run: (signal: AbortSignal) => unknown, signal: AbortSignal, timeoutMs: number): Promise<unknown> {
  signal.throwIfAborted()
  const deadlineAt = performance.now() + timeoutMs
  const expired = new PreparationDeadline()
  let stop!: (reason: unknown) => void
  const stopped = new Promise<never>((_resolve, reject) => { stop = reject })
  const abort = () => stop(signal.reason)
  signal.addEventListener('abort', abort, { once: true })
  // One timer ends the race and aborts the preparation's own signal together.
  const deadline = new AbortController()
  const timer = setTimeout(() => {
    deadline.abort(expired)
    stop(expired)
  }, timeoutMs)
  try {
    // The preparation's own signal follows the caller and the deadline, so cooperative code
    // can stop early; the race below does not depend on it.
    const preparationSignal = AbortSignal.any([signal, deadline.signal])
    const result = await Promise.race([stopped, Promise.resolve().then(() => {
      signal.throwIfAborted()
      return run(preparationSignal)
    })])
    signal.throwIfAborted()
    if (performance.now() >= deadlineAt) throw expired
    return result
  } finally {
    clearTimeout(timer)
    signal.removeEventListener('abort', abort)
  }
}

/** A product's settled 4xx refusal. */
function settledRefusal(error: unknown): error is RegistryError & { status: number } {
  return error instanceof RegistryError && error.kind === 'refused' && !error.outcomeUnknown &&
    error.status !== undefined && error.status >= 400 && error.status < 500
}

/** A refusal that says the attempt key was already spent, so the first attempt may have acted. */
function spentKey(error: RegistryError & { status: number }): boolean {
  return error.status === 409 && error.code === 'idempotency.key-reused' ||
    error.status === 410 && error.code === 'idempotency.expired'
}

/** A product's own refusal, or an unresolved answer for a spent key; undefined for anything else. */
function productRefusal(error: unknown): Response | undefined {
  if (!settledRefusal(error)) return undefined
  if (spentKey(error)) return unresolvedOutcome(error.status)
  return reply({ message: 'BReg refused the request.' }, error.status)
}

/**
 * Use on the trusted invoker's gateway-only listener. Preparation must reproduce the same input on retry.
 *
 * The handler checks only the bearer's shape. BReg verifies it at dispatch, after `prepare` has run, so
 * serve the handler only behind the Session gateway, on a listener nothing else can reach. The binding's
 * path is the browser-facing `/api/functions/<name>`: a gateway that relays to `/functions/<name>`
 * needs the host to hand the handler a request with the browser-facing path.
 *
 * The binding minimises the arguments `prepare` receives: one projected value and a signal, never the
 * Request, a header, the caller's credential or a product client. It does not isolate `prepare`. The
 * callback runs in the invoker's process, so code there can reach whatever that process can, including
 * the next caller's request. Use it only for trusted, reviewed function code, and run unreviewed
 * functions outside the invoker's process.
 *
 * An unresolved answer (`holder-action.outcome-unresolved`) means the product may have acted. The page
 * must keep the original attempt key and body until a matching receipt arrives, even through an
 * ordinary refusal of a retry such as an expired sign-in: the handler is stateless and cannot tell
 * such a refusal apart from one on a fresh attempt, and a new key can create a second Record.
 */
export function createHolderActionHandler<Preparation extends object, Input extends object>(
  binding: HolderActionBinding<Preparation, Input>,
  prepare: (input: Preparation, options: { signal: AbortSignal }) => unknown | Promise<unknown>,
  options: HolderActionOptions = {},
): (request: Request) => Promise<Response> {
  // Read the binding once: later changes to the object it came from have no effect.
  const { kind, path, preparationTimeoutMs, parsePreparation } = binding
  if (kind !== 'target' && kind !== 'create') throw new TypeError('Expected a target or create holder binding.')
  const target = kind === 'target' ? { parseSubmission: binding.parseSubmission, invoke: binding.invoke } : undefined
  const create = kind === 'create' && binding.kind === 'create' ? { parseSubmission: binding.parseSubmission, invoke: binding.invoke } : undefined
  if (!/^\/api\/functions\/[a-z][a-z0-9_-]{0,63}$/u.test(path)) throw new TypeError('Expected a declared function path.')
  if (!Number.isSafeInteger(preparationTimeoutMs) || preparationTimeoutMs < 1 || preparationTimeoutMs > 2_147_483_647) {
    throw new TypeError('Expected a bounded preparation deadline.')
  }
  const { onOutcome } = options
  if (onOutcome !== undefined && typeof onOutcome !== 'function') throw new TypeError('Expected an outcome hook function.')

  return async request => {
    let attemptKey: string | undefined
    const report = (outcomeClass: HolderOutcomeClass, response: Response): Response => {
      if (onOutcome) {
        const failed = () => { console.error('The holder outcome hook failed.') }
        try {
          // A hook may be async: a rejection is logged like a throw, never left unhandled.
          const returned: unknown = onOutcome({ class: outcomeClass, attemptKey, status: response.status })
          if (typeof (returned as PromiseLike<unknown> | undefined)?.then === 'function') {
            Promise.resolve(returned).catch(failed)
          }
        } catch {
          failed()
        }
      }
      return response
    }
    // A failed preparation: the deadline, the caller going away, or the function itself.
    const preparationFailure = (error: unknown): Response => report(
      error instanceof PreparationDeadline ? 'preparation-deadline'
        : request.signal.aborted ? 'cancelled' : 'preparation-failed',
      reply({ message: 'The function could not prepare the request.' }, 502))
    // No usable input: the caller went away, or the host's parser refused the preparation.
    const noInput = (): Response => report(request.signal.aborted ? 'cancelled' : 'preparation-refused',
      reply({ message: 'The function could not prepare the request.' }, 502))
    const dispatchFailure = (error: unknown): Response => {
      const refusal = productRefusal(error)
      if (refusal) return report(settledRefusal(error) && spentKey(error) ? 'unresolved' : 'product-refused', refusal)
      return report('unresolved', unresolvedOutcome())
    }

    const url = new URL(request.url)
    if (request.method !== 'POST' || url.pathname !== path || url.search || url.hash) {
      return report('request-refused', reply({ message: 'Unknown function route.' }, 404))
    }
    const credential = /^Bearer ([A-Za-z0-9._-]+)$/u.exec(request.headers.get('authorization') ?? '')?.[1]
    if (!credential) return report('unauthenticated', reply({ message: 'Sign in to continue.' }, 401))

    const idempotencyKey = request.headers.get('idempotency-key')?.toLowerCase()
    const mediaType = request.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase()
    if (!idempotencyKey || !uuid.test(idempotencyKey) || mediaType !== 'application/json') {
      return report('request-refused', reply({ message: 'Send a JSON request with its attempt key.' }, 400))
    }
    attemptKey = idempotencyKey
    let body: unknown
    try {
      body = await readSubmission(request)
    } catch {
      return report('request-refused', reply({ message: 'Send a valid JSON request.' }, 400))
    }
    if (body === bodyTooLarge) return report('request-refused', reply({ message: 'The request is too large.' }, 413))

    if (create) {
      let created: HolderCreateSubmission<Preparation> | undefined
      try {
        if (body !== undefined) created = create.parseSubmission(body)
      } catch {
        return report('request-refused', reply({ message: 'Send a valid JSON request.' }, 400))
      }
      if (!created) return report('request-refused', reply({ message: 'Send the declared request.' }, 400))
      let input: Input | undefined
      try {
        input = parsePreparation(await prepareInTime(
          signal => prepare(created.preparation, { signal }), request.signal, preparationTimeoutMs))
      } catch (error) {
        return preparationFailure(error)
      }
      if (!input || request.signal.aborted) return noInput()
      try {
        const result = await create.invoke(credential, { idempotencyKey, input, signal: request.signal })
        // A receipt at revision 1 names a Record this attempt key inserted: BReg writes revision 1
        // on insert, and a same-key replay returns the stored receipt, revision 1 included, even
        // after later changes. BReg's idempotency per issuer, subject and key gives the single effect.
        if (typeof result.recordId === 'string' && uuid.test(result.recordId) && result.revision === 1) {
          return report('succeeded', reply({ recordId: result.recordId }, 200))
        }
      } catch (error) {
        return dispatchFailure(error)
      }
      return report('unresolved', unresolvedOutcome())
    }

    let submission: HolderSubmission<Preparation> | undefined
    try {
      if (body !== undefined) submission = target!.parseSubmission(body)
    } catch {
      return report('request-refused', reply({ message: 'Send a valid JSON request.' }, 400))
    }
    if (typeof submission?.recordId !== 'string' || typeof submission.ifMatch !== 'string' ||
      !uuid.test(submission.recordId) || !strongTag.test(submission.ifMatch)) {
      return report('request-refused', reply({ message: 'Send a record and its reviewed condition.' }, 400))
    }
    const { recordId, ifMatch, preparation } = submission

    let input: Input | undefined
    try {
      input = parsePreparation(await prepareInTime(
        signal => prepare(preparation, { signal }), request.signal, preparationTimeoutMs))
    } catch (error) {
      return preparationFailure(error)
    }
    if (!input || request.signal.aborted) return noInput()

    try {
      const result = await target!.invoke(credential, { recordId, ifMatch, idempotencyKey, input, signal: request.signal })
      if (result.recordId === recordId) return report('succeeded', reply({ recordId }, 200))
    } catch (error) {
      return dispatchFailure(error)
    }
    return report('unresolved', unresolvedOutcome())
  }
}
