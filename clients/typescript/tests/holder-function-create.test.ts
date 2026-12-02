import assert from 'node:assert/strict'
import test from 'node:test'
import { RegistryError, Transport, type CallOptions, type Operation } from '../core.ts'
import { createHolderActionHandler } from '../holder-function.ts'

// A create-shaped holder binding: the Action makes one new Record, so the
// submission names no target and no condition. Neither the page nor the
// function can name the new Record's owner. As in the real register-business
// plan, BReg plans the owning office itself and refuses a create outside the
// caller's office through the Action target's row boundary.
const route = '/api/functions/register-business'
const attemptId = '6c0e4c3d-1d0b-4c55-9d43-4ad2a3b3a1f7'
const registrarAuthorization = 'Bearer synthetic-registrar'
const traceId = '33333333333333333333333333333333'
const traceparent = `00-${traceId}-4444444444444444-01`
const submission = { legalName: '  Harbour Bicycle Cooperative ', registrationNumber: 'br-2026-001' }
const prepared = { legalName: 'Harbour Bicycle Cooperative', registrationNumber: 'BR-2026-001' }
const registrar = { subject: 'registrar-a', office: 'central', actor: 'human', client: 'business-registrar',
  profile: 'business-registrar', audience: 'businesses' }
const identities = new Map([
  [registrarAuthorization, registrar],
  ['Bearer synthetic-registrar-renewed', registrar],
  ['Bearer synthetic-reader', { ...registrar, profile: 'business-status' }],
  ['Bearer synthetic-other-audience', { ...registrar, audience: 'other' }],
  ['Bearer synthetic-north-registrar', { ...registrar, subject: 'registrar-north', office: 'north' }],
])
// The office register-business plans for every new business Record.
const plannedOffice = 'central'

const registration: Operation = {
  method: 'POST', path: '/v1/actions/register-business', product: 'breg',
  accessProfileParameter: true, accessProfileRequired: true,
  keyed: true, mutating: true, requestMediaType: 'application/json',
  problemValidators: { default: value => exactObject(value, ['code', 'detail', 'status', 'title', 'traceId', 'type']) },
  responses: { 200: [{ mode: 'json', mediaType: 'application/json' }] },
}

type RegistrationInput = { legalName: string; registrationNumber: string }
type RegistrationReceipt = { results: { business?: { recordId: string; revision: number } } }

function exactObject(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key))
}

// Host-owned: the page sends only the two business fields.
function parseSubmission(value: unknown) {
  if (!exactObject(value, ['legalName', 'registrationNumber']) ||
    typeof value.legalName !== 'string' || typeof value.registrationNumber !== 'string') return undefined
  return { preparation: { legalName: value.legalName, registrationNumber: value.registrationNumber } }
}

// Host-owned: the function may return only the Action's two inputs.
function parsePreparation(value: unknown) {
  if (!exactObject(value, ['legalName', 'registrationNumber']) ||
    typeof value.legalName !== 'string' || typeof value.registrationNumber !== 'string') return undefined
  return { legalName: value.legalName, registrationNumber: value.registrationNumber }
}

// The declared function: a pure normalisation of what the page submitted.
function prepareRegistration({ legalName, registrationNumber }: RegistrationInput) {
  return { legalName: legalName.trim(), registrationNumber: registrationNumber.trim().toUpperCase() }
}

function request(options: { path?: string; method?: string; authorization?: string | null; body?: unknown; key?: string; signal?: AbortSignal } = {}) {
  const { path = route, method = 'POST', authorization = registrarAuthorization, body = submission, key = attemptId, signal } = options
  const headers = new Headers({
    'Content-Type': 'application/json', 'Idempotency-Key': key,
    'Registry-Client': 'page', Cookie: 'synthetic-cookie', 'X-Actor': 'synthetic-spoofed-actor',
  })
  if (authorization !== null) headers.set('Authorization', authorization)
  return new Request('https://service.test' + path, {
    method, headers, body: method === 'GET' ? undefined : JSON.stringify(body), signal,
  })
}

function setup(prepare: (input: RegistrationInput) => unknown = prepareRegistration,
  { loseFirstReceipt = false, receiptRevision = 1, omitReceipt = false, replayProblem, preparationTimeoutMs = 1000,
    receiptRecordId, parse = parseSubmission, answer }: {
    answer?: (signal: AbortSignal | null | undefined) => Response | Promise<Response>
    loseFirstReceipt?: boolean; receiptRevision?: number; omitReceipt?: boolean; preparationTimeoutMs?: number
    replayProblem?: 'idempotency.key-reused' | 'idempotency.expired'; receiptRecordId?: string
    parse?: (value: unknown) => { preparation: RegistrationInput } | undefined
  } = {},
) {
  const preparations: unknown[][] = []
  const preparationSignals: AbortSignal[] = []
  const invokeSignals: AbortSignal[] = []
  const calls: { url: string; headers: Record<string, string>; body: unknown }[] = []
  // Each new Record and the owner BReg derived for it from the verified caller.
  const records = new Map<string, { owner: string; input: RegistrationInput }>()
  const committed = new Map<string, { command: string; recordId: string }>()
  let next = 0

  const fetchProduct: typeof fetch = async (target, options) => {
    const url = new URL(String(target))
    const headers = new Headers(options?.headers)
    const body = JSON.parse(String(options?.body))
    calls.push({ url: url.href, headers: Object.fromEntries(headers), body })
    if (answer) return answer(options?.signal)
    if (url.pathname !== registration.path || options?.method !== 'POST' ||
      url.searchParams.get('accessProfile') !== 'business-registrar') {
      throw new Error('The caller changed the checked Action contract.')
    }
    const refuse = (status: number, code: string) => Response.json({
      status, code, detail: 'product-only detail', title: 'BReg refused the request.', traceId,
      type: 'https://id.registrystack.org/problems/registry-breg/' + code.replaceAll('.', '/'),
    }, { status, headers: { 'Content-Type': 'application/problem+json', 'Cache-Control': 'no-store', traceparent } })
    const receipt = (recordId: string) => Response.json({ action: 'register-business', applicationId: attemptId,
      results: omitReceipt ? {} : { business: { recordId: receiptRecordId ?? recordId, recordType: 'business', revision: receiptRevision } },
    }, { headers: { 'Cache-Control': 'no-store', traceparent } })
    const identity = identities.get(headers.get('authorization') ?? '')
    if (!identity || identity.audience !== 'businesses') return refuse(401, 'authentication.refused')
    if (identity.profile !== 'business-registrar') return refuse(403, 'profile.not-authorized')
    if (!exactObject(body, ['input']) || !exactObject(body.input, ['legalName', 'registrationNumber'])) {
      return refuse(400, 'request.invalid')
    }
    const receiptKey = identity.subject + ':' + headers.get('idempotency-key')
    const command = JSON.stringify(body)
    const earlier = committed.get(receiptKey)
    if (earlier) {
      if (replayProblem) return refuse(replayProblem === 'idempotency.expired' ? 410 : 409, replayProblem)
      if (earlier.command !== command) return refuse(409, 'idempotency.key-reused')
      return receipt(earlier.recordId)
    }
    // The plan fixes the office. Natively, the row policy's check on the Action target's row
    // boundary refuses the insert for a caller from another office with 412 precondition.failed.
    if (identity.office !== plannedOffice) return refuse(412, 'precondition.failed')
    const recordId = `00000000-0000-4000-8000-${String(++next).padStart(12, '0')}`
    committed.set(receiptKey, { command, recordId })
    records.set(recordId, {
      owner: plannedOffice,
      input: { legalName: String(body.input.legalName), registrationNumber: String(body.input.registrationNumber) },
    })
    if (loseFirstReceipt && calls.length === 1) {
      throw new Error('Simulated lost product receipt')
    }
    return receipt(recordId)
  }

  const handle = createHolderActionHandler({
    kind: 'create',
    path: route,
    preparationTimeoutMs,
    parseSubmission: parse,
    parsePreparation,
    async invoke(credential, { input, idempotencyKey, signal }) {
      invokeSignals.push(signal)
      const transport = new Transport({ baseUrl: 'https://businesses.test', token: () => credential, fetch: fetchProduct })
      const { data } = await transport.call<RegistrationReceipt>(registration, {
        idempotencyKey, signal, query: { accessProfile: 'business-registrar' }, body: { input },
      } as CallOptions & { query: Record<string, string>; body: unknown })
      const business = data.results.business
      if (!business) throw new Error('BReg returned no business receipt.')
      return { recordId: business.recordId, revision: business.revision }
    },
  }, (value, options) => {
    preparations.push([value])
    preparationSignals.push(options.signal)
    return prepare(value)
  })
  return { handle, preparations, preparationSignals, invokeSignals, calls, records }
}

test('a create binding prepares the projected value and invokes the Action with no target or condition', async () => {
  const { handle, preparations, calls, records } = setup()
  const result = await handle(request())
  assert.equal(result.status, 200)
  const { recordId } = await result.json() as { recordId: string }
  assert.deepEqual(preparations, [[submission]])
  assert.equal(calls.length, 1)
  const call = calls[0]!
  assert.equal(call.url, 'https://businesses.test/v1/actions/register-business?accessProfile=business-registrar')
  assert.equal(call.headers.authorization, registrarAuthorization)
  assert.equal(call.headers['idempotency-key'], attemptId)
  for (const header of ['cookie', 'registry-client', 'x-actor']) assert.equal(call.headers[header], undefined)
  assert.deepEqual(call.body, { input: prepared })
  assert.deepEqual([...records], [[recordId, { owner: 'central', input: prepared }]])
})

test('neither the page nor the function can name the owner of a created Record', async () => {
  // A page that names an owner is refused before preparation.
  const named = setup()
  const refused = await named.handle(request({ body: { ...submission, registeringOffice: 'north' } }))
  assert.equal(refused.status, 400)
  assert.equal(named.preparations.length, 0)
  assert.equal(named.calls.length, 0)

  // A function that hard-codes an owner or a record ID cannot reach BReg.
  for (const extra of [{ registeringOffice: 'north' }, { recordId: '00000000-0000-4000-8000-000000000999' }]) {
    const hardCoded = setup(input => ({ ...prepareRegistration(input), ...extra }))
    const answer = await hardCoded.handle(request())
    assert.equal(answer.status, 502, JSON.stringify(extra))
    assert.equal(hardCoded.calls.length, 0, JSON.stringify(extra))
    assert.equal(hardCoded.records.size, 0, JSON.stringify(extra))
  }
})

test('a create binding refuses a request outside the declared binding before preparation or BReg', async () => {
  for (const options of [
    { path: '/api/functions/other' }, { path: route + '?accessProfile=admin' }, { method: 'PUT' },
    { authorization: null }, { authorization: 'Basic synthetic' }, { key: 'not-a-key' },
    { body: { legalName: 'Only a name' } }, { body: [submission] },
  ]) {
    const { handle, preparations, calls } = setup()
    const answer = await handle(request(options))
    assert.ok(answer.status >= 400 && answer.status < 500, `${JSON.stringify(options)}: ${answer.status}`)
    assert.equal(preparations.length, 0, JSON.stringify(options))
    assert.equal(calls.length, 0, JSON.stringify(options))
  }
})

test('a create binding answers only for one new Record', async () => {
  // An existing Record's revision, or no Record, leaves the attempt unresolved.
  for (const options of [{ receiptRevision: 2 }, { omitReceipt: true }]) {
    const { handle } = setup(prepareRegistration, options)
    const answer = await handle(request())
    assert.equal(answer.status, 502, JSON.stringify(options))
    assert.equal((await answer.json() as { code: string }).code, 'holder-action.outcome-unresolved')
  }
})

test('a create binding retry after a lost receipt returns the same new Record once', async () => {
  const { handle, calls, records } = setup(prepareRegistration, { loseFirstReceipt: true })
  const first = await handle(request())
  assert.equal(first.status, 502)
  assert.equal((await first.json() as { code: string }).code, 'holder-action.outcome-unresolved')
  const retried = await handle(request({ authorization: 'Bearer synthetic-registrar-renewed' }))
  assert.equal(retried.status, 200)
  const { recordId } = await retried.json() as { recordId: string }
  assert.deepEqual([...records.keys()], [recordId])
  assert.equal(calls.length, 2)
  assert.deepEqual(calls[1]!.body, calls[0]!.body)
  assert.equal(calls[1]!.headers['idempotency-key'], calls[0]!.headers['idempotency-key'])
})

test('a create binding keeps a spent key unresolved', async () => {
  for (const replayProblem of ['idempotency.key-reused', 'idempotency.expired'] as const) {
    const { handle, records } = setup(prepareRegistration, { replayProblem })
    assert.equal((await handle(request())).status, 200)
    const replay = await handle(request())
    assert.equal(replay.status, replayProblem === 'idempotency.expired' ? 410 : 409)
    assert.equal((await replay.json() as { code: string }).code, 'holder-action.outcome-unresolved')
    assert.equal(records.size, 1)
  }
})

test('a create binding product refusal stays a refusal', async () => {
  for (const [authorization, status] of [
    ['Bearer synthetic-reader', 403], ['Bearer synthetic-other-audience', 401],
    // A registrar outside the planned office: the Action target's row boundary refuses it.
    ['Bearer synthetic-north-registrar', 412],
  ] as const) {
    const { handle, records } = setup()
    const answer = await handle(request({ authorization }))
    assert.equal(answer.status, status)
    assert.equal(records.size, 0)
  }
})

test('cancellation before or during a create preparation makes no Action call', { timeout: 3000 }, async () => {
  const early = setup()
  const aborted = new AbortController()
  aborted.abort()
  assert.equal((await early.handle(request({ signal: aborted.signal }))).status, 502)
  assert.equal(early.preparations.length, 0)
  assert.equal(early.calls.length, 0)

  let release!: (value: unknown) => void
  const pending = setup(() => new Promise(resolve => { release = resolve }))
  const during = new AbortController()
  const answer = pending.handle(request({ signal: during.signal }))
  while (pending.preparations.length === 0) await new Promise(resolve => setImmediate(resolve))
  during.abort()
  assert.equal((await answer).status, 502)
  release(prepared)
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(pending.calls.length, 0)
  assert.equal(pending.records.size, 0)
})

test('a binding names its kind, and a target binding still needs its target and condition', () => {
  const common = {
    path: route, preparationTimeoutMs: 1000, parseSubmission, parsePreparation,
    async invoke() { return { recordId: '00000000-0000-4000-8000-000000000001', revision: 1 } },
  }
  for (const kind of [undefined, 'update', 'Create']) {
    assert.throws(() => createHolderActionHandler({ ...common, kind } as never, prepareRegistration),
      /Expected a target or create holder binding/u, String(kind))
  }
})

test('a target binding refuses a submission without its target and condition', async () => {
  let invoked = 0
  const handle = createHolderActionHandler({
    kind: 'target', path: route, preparationTimeoutMs: 1000, parsePreparation,
    // A target parser that drops the target: the handler must still refuse.
    parseSubmission: value => parseSubmission(value) as never,
    async invoke() {
      invoked += 1
      return { recordId: '00000000-0000-4000-8000-000000000001' }
    },
  }, prepareRegistration)
  const answer = await handle(request())
  assert.equal(answer.status, 400)
  assert.equal(invoked, 0)
})

test('keeping the attempt key through a refused retry leaves one Record', async () => {
  // A lost receipt leaves the attempt unresolved. A retry with an expired credential is an
  // ordinary refusal, which the handler cannot tell apart statelessly. A page that keeps the
  // original key and body, as the binding documents, still ends with one Record.
  const { handle, records } = setup(prepareRegistration, { loseFirstReceipt: true })
  assert.equal((await handle(request())).status, 502)
  assert.equal((await handle(request({ authorization: 'Bearer synthetic-expired' }))).status, 401)
  const retried = await handle(request({ authorization: 'Bearer synthetic-registrar-renewed' }))
  assert.equal(retried.status, 200)
  assert.deepEqual([...records.keys()], [(await retried.json() as { recordId: string }).recordId])
})

test('a create receipt naming a record that is not a UUID leaves the attempt unresolved', async () => {
  const { handle } = setup(prepareRegistration, { receiptRecordId: 'not-a-record' })
  const answer = await handle(request())
  assert.equal(answer.status, 502)
  assert.equal((await answer.json() as { code: string }).code, 'holder-action.outcome-unresolved')
})

test('a synchronous preparation that overruns its deadline makes no Action call', async () => {
  const { handle, calls } = setup(input => {
    const until = performance.now() + 40
    while (performance.now() < until) { /* busy */ }
    return prepareRegistration(input)
  }, { preparationTimeoutMs: 10 })
  assert.equal((await handle(request())).status, 502)
  assert.equal(calls.length, 0)
})

test('the preparation signal aborts at the deadline', { timeout: 3000 }, async () => {
  let observed: AbortSignal | undefined
  let invoked = 0
  const slow = createHolderActionHandler({
    kind: 'create', path: route, preparationTimeoutMs: 20, parseSubmission, parsePreparation,
    async invoke() {
      invoked += 1
      return { recordId: '00000000-0000-4000-8000-000000000001', revision: 1 }
    },
  }, async (value, { signal }) => {
    observed = signal
    await new Promise(resolve => setTimeout(resolve, 80))
    return prepareRegistration(value)
  })
  assert.equal((await slow(request())).status, 502)
  assert.equal(observed?.aborted, true)
  assert.equal(invoked, 0)
})

test('the preparation deadline removes its timer and abort listener', async () => {
  const controller = new AbortController()
  const signal = controller.signal
  let added = 0
  let removed = 0
  const addEventListener = signal.addEventListener.bind(signal)
  const removeEventListener = signal.removeEventListener.bind(signal)
  signal.addEventListener = ((...args: Parameters<typeof addEventListener>) => {
    if (args[0] === 'abort') added += 1
    return addEventListener(...args)
  }) as typeof signal.addEventListener
  signal.removeEventListener = ((...args: Parameters<typeof removeEventListener>) => {
    if (args[0] === 'abort') removed += 1
    return removeEventListener(...args)
  }) as typeof signal.removeEventListener
  const { handle } = setup(prepareRegistration, { preparationTimeoutMs: 600_000 })
  // Count the timers the handler starts and clears, so a leaked timer fails here.
  const started = new Set<unknown>()
  const realSetTimeout = globalThis.setTimeout
  const realClearTimeout = globalThis.clearTimeout
  globalThis.setTimeout = ((...args: Parameters<typeof setTimeout>) => {
    const timer = realSetTimeout(...args)
    if (args[1] === 600_000) started.add(timer)
    return timer
  }) as typeof setTimeout
  globalThis.clearTimeout = ((timer?: Parameters<typeof clearTimeout>[0]) => {
    started.delete(timer)
    return realClearTimeout(timer)
  }) as typeof clearTimeout
  // The handler reads the caller's signal from the Request; hand it the spied one.
  class SpiedRequest extends Request {
    override get signal() { return signal }
  }
  let answer: Response
  try {
    answer = await handle(new SpiedRequest(request()))
  } finally {
    globalThis.setTimeout = realSetTimeout
    globalThis.clearTimeout = realClearTimeout
  }
  // Clear any leaked timer before asserting, so a leak fails the test instead of hanging it.
  const leaked = started.size
  for (const timer of started) realClearTimeout(timer as Parameters<typeof clearTimeout>[0])
  assert.equal(answer.status, 200)
  assert.ok(added >= 1)
  assert.equal(removed, added)
  assert.equal(leaked, 0, 'a deadline timer was left running')
})

test('a create preparation receives the host projection, not the raw body', async () => {
  // A host parser that admits a note the function does not need, and drops it.
  const parse = (value: unknown) => {
    if (!exactObject(value, ['legalName', 'registrationNumber', 'note']) ||
      typeof value.legalName !== 'string' || typeof value.registrationNumber !== 'string') return undefined
    return { preparation: { legalName: value.legalName, registrationNumber: value.registrationNumber } }
  }
  const { handle, preparations } = setup(prepareRegistration, { parse })
  assert.equal((await handle(request({ body: { ...submission, note: 'not for the function' } }))).status, 200)
  assert.deepEqual(preparations, [[submission]])
})

test('the caller signal reaches the Action call and the preparation', async () => {
  const controller = new AbortController()
  const { handle, invokeSignals, preparationSignals } = setup()
  assert.equal((await handle(request({ signal: controller.signal }))).status, 200)
  assert.equal(invokeSignals.length, 1)
  assert.equal(preparationSignals.length, 1)
  controller.abort()
  assert.equal(invokeSignals[0]!.aborted, true)
  assert.equal(preparationSignals[0]!.aborted, true)
})

test('the attempt key is forwarded in lower case', async () => {
  const { handle, calls } = setup()
  assert.equal((await handle(request({ key: attemptId.toUpperCase() }))).status, 200)
  assert.equal(calls[0]!.headers['idempotency-key'], attemptId)
})

test('a binding kind changed after construction has no effect', async () => {
  const binding = {
    kind: 'create' as 'create' | 'target', path: route, preparationTimeoutMs: 1000, parseSubmission, parsePreparation,
    async invoke() { return { recordId: '00000000-0000-4000-8000-000000000001', revision: 1 } },
  }
  const handle = createHolderActionHandler(binding as never, prepareRegistration)
  binding.kind = 'target'
  const answer = await handle(request())
  assert.equal(answer.status, 200)
})

test('an answer that is not a product refusal leaves the attempt unresolved', async () => {
  // A 5xx may follow a commit, and a 2xx the client cannot read may carry one: neither is a refusal.
  for (const [name, answer] of [
    ['5xx problem', () => Response.json({ status: 503, code: 'service.unavailable', detail: 'd', title: 't', traceId,
      type: 'https://id.registrystack.org/problems/registry-breg/service/unavailable' },
    { status: 503, headers: { 'Content-Type': 'application/problem+json', traceparent } })],
    ['unreadable 2xx', () => new Response('not json', { status: 200, headers: { 'Content-Type': 'application/json' } })],
    // A 4xx with no problem body may come from a proxy, not from BReg's decision.
    ['4xx without a problem', () => new Response('denied', { status: 403, headers: { 'Content-Type': 'text/plain' } })],
  ] as const) {
    const { handle, calls } = setup(prepareRegistration, { answer })
    const result = await handle(request())
    assert.equal(result.status, 502, name)
    assert.equal((await result.json() as { code: string }).code, 'holder-action.outcome-unresolved', name)
    assert.equal(calls.length, 1, name)
  }
})

test('a caller abort after dispatch leaves the attempt unresolved', { timeout: 3000 }, async () => {
  const controller = new AbortController()
  const { handle, calls } = setup(prepareRegistration, {
    answer: signal => new Promise((_resolve, reject) => {
      signal?.addEventListener('abort', () => reject(signal.reason), { once: true })
      controller.abort()
    }),
  })
  const result = await handle(request({ signal: controller.signal }))
  assert.equal(result.status, 502)
  assert.equal((await result.json() as { code: string }).code, 'holder-action.outcome-unresolved')
  assert.equal(calls.length, 1)
})

test('a create request that is not JSON is refused before preparation', async () => {
  // A cross-site form cannot send application/json without a preflight.
  for (const type of ['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data']) {
    const { handle, preparations, calls } = setup()
    const forged = new Request('https://service.test' + route, {
      method: 'POST', body: JSON.stringify(submission),
      headers: { 'Content-Type': type, 'Idempotency-Key': attemptId, Authorization: registrarAuthorization },
    })
    assert.equal((await handle(forged)).status, 400, type)
    assert.deepEqual([preparations.length, calls.length], [0, 0], type)
  }
})

test('every handler answer is marked no-store', async () => {
  const { handle } = setup()
  for (const answer of [await handle(request()), await handle(request({ authorization: null })),
    await handle(request({ path: '/api/functions/other' }))]) {
    assert.equal(answer.headers.get('cache-control'), 'no-store')
  }
})

test('a host invoke error is a refusal only when refused, settled and 4xx', async () => {
  // Each error fails exactly one of the three conditions, so each condition is needed on its own.
  const refusal = (kind: 'refused' | 'unexpected', status: number, outcomeUnknown: boolean) =>
    new RegistryError({ kind, reason: 'status', status, outcomeUnknown })
  for (const [name, error, expected] of [
    ['settled 4xx refusal', refusal('refused', 403, false), 403],
    ['4xx refusal with an unknown outcome', refusal('refused', 403, true), 502],
    ['5xx marked refused', refusal('refused', 503, false), 502],
    ['unexpected 4xx', refusal('unexpected', 403, false), 502],
  ] as const) {
    const handle = createHolderActionHandler({
      kind: 'create', path: route, preparationTimeoutMs: 1000, parseSubmission, parsePreparation,
      async invoke() { throw error },
    }, prepareRegistration)
    const result = await handle(request())
    assert.equal(result.status, expected, name)
    if (expected === 502) {
      assert.equal((await result.json() as { code: string }).code, 'holder-action.outcome-unresolved', name)
    }
  }
})
