import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after } from 'node:test'
import { pathToFileURL } from 'node:url'
import { Transport, type CallOptions, type Operation } from '../core.ts'
import { generateFile } from '../generate.ts'
import { createHolderActionHandler } from '../holder-function.ts'

const route = '/api/functions/renew'
const licenceId = 'c137aa49-8a74-4d63-9f38-47fde38b2949'
const otherLicenceId = 'a4d5b3fe-eaf4-456e-ae33-9ef6b85fa4b2'
const reviewedExpiresOn = '2027-06-30'
const newExpiresOn = '2028-06-30'
const ifMatch = '"reviewed-revision"'
const otherIfMatch = '"other-reviewed-revision"'
const attemptId = '08114403-75d2-48d3-961a-5d4fb8b19687'
const holderAuthorization = 'Bearer synthetic-holder'
const traceId = '11111111111111111111111111111111'
const traceparent = `00-${traceId}-2222222222222222-01`
const submission = { licenceId, reviewedExpiresOn, preconditions: { licenceId: { ifMatch } } }
const holder = { subject: 'person-a', holderRef: 'holder-a', actor: 'human', client: 'licence-holder',
  profile: 'licence-holder', audience: 'licences' }
const identities = new Map([
  [holderAuthorization, holder],
  ['Bearer synthetic-holder-renewed', holder],
  ['Bearer synthetic-other-subject', { ...holder, subject: 'person-b', holderRef: 'holder-b' }],
  ['Bearer synthetic-agent', { ...holder, actor: 'agent' }],
  ['Bearer synthetic-officer', { ...holder, profile: 'licence-officer' }],
  ['Bearer synthetic-other-client', { ...holder, client: 'other' }],
  ['Bearer synthetic-other-audience', { ...holder, audience: 'other' }],
])
const records = new Map([[licenceId, { holderRef: 'holder-a', ifMatch }],
  [otherLicenceId, { holderRef: 'holder-b', ifMatch: otherIfMatch }]])
const otherSubmission = { ...submission, licenceId: otherLicenceId, preconditions: { licenceId: { ifMatch: otherIfMatch } } }

const renewal: Operation = {
  method: 'POST', path: '/v1/actions/renew', product: 'breg',
  accessProfileParameter: true, accessProfileRequired: true,
  keyed: true, mutating: true, requestMediaType: 'application/json',
  problemValidators: { default: value => exactObject(value, ['code', 'detail', 'status', 'title', 'traceId', 'type']) },
  responses: { 200: [{ mode: 'json', mediaType: 'application/json' }] },
}

type RenewalInput = { licenceId: string; newExpiresOn: string }
type RenewalOptions = CallOptions & { accessProfile: 'licence-holder'; preconditions: { licenceId: { ifMatch: string } } }
type RenewalReceipt = { results: { licence?: { recordId: string } } }
type RenewalClient = {
  invoke(action: 'renew', input: RenewalInput, options: RenewalOptions): Promise<{ data: RenewalReceipt }>
}

let renewalClient = (transport: Transport): RenewalClient => ({
  invoke(_action, input, { accessProfile, preconditions, ...options }) {
    return transport.call<RenewalReceipt>(renewal, { ...options, query: { accessProfile }, body: { input, preconditions } })
  },
})

// Re-run the same synthetic transport cases using a client generated from the medical project's OpenAPI.
const medicalOpenApi = process.env.REGISTRY_HOLDER_TEST_OPENAPI
if (medicalOpenApi) {
  const scratch = mkdtempSync(join(tmpdir(), 'registry-holder-openapi-'))
  after(() => rmSync(scratch, { recursive: true }))
  writeFileSync(join(scratch, 'package.json'), '{"type":"module"}\n')
  const output = join(scratch, 'medical-renewal.ts')
  generateFile(medicalOpenApi, output, false, true, [], true)
  const { Client } = await import(pathToFileURL(output).href) as { Client: new (transport: Transport) => RenewalClient }
  renewalClient = transport => new Client(transport)
}

function exactObject(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key))
}

function parseSubmission(value: unknown) {
  if (!exactObject(value, ['licenceId', 'reviewedExpiresOn', 'preconditions']) ||
    typeof value.licenceId !== 'string' || typeof value.reviewedExpiresOn !== 'string' ||
    !exactObject(value.preconditions, ['licenceId']) || !exactObject(value.preconditions.licenceId, ['ifMatch']) ||
    typeof value.preconditions.licenceId.ifMatch !== 'string') return undefined
  return {
    recordId: value.licenceId, ifMatch: value.preconditions.licenceId.ifMatch,
    preparation: { reviewedExpiresOn: value.reviewedExpiresOn },
  }
}

function parsePreparation(value: unknown) {
  if (!exactObject(value, ['newExpiresOn']) || typeof value.newExpiresOn !== 'string') return undefined
  return { newExpiresOn: value.newExpiresOn }
}

function request(options: { path?: string; authorization?: string | null; body?: unknown; key?: string; signal?: AbortSignal } = {}) {
  const { path = route, authorization = holderAuthorization, body = submission, key = attemptId, signal } = options
  const headers = new Headers({
    'Content-Type': 'application/json', 'Idempotency-Key': key,
    'Registry-Client': 'page', Cookie: 'synthetic-cookie', 'X-Actor': 'synthetic-spoofed-actor',
  })
  if (authorization !== null) headers.set('Authorization', authorization)
  return new Request('https://service.test' + path, { method: 'POST', headers, body: JSON.stringify(body), signal })
}

function prepareRenewal({ reviewedExpiresOn }: { reviewedExpiresOn: string }) {
  const year = Number(reviewedExpiresOn.slice(0, 4))
  return { newExpiresOn: String(year + 1) + reviewedExpiresOn.slice(4) }
}

function setup(prepare: (input: { reviewedExpiresOn: string }) => unknown = prepareRenewal,
  { loseFirstReceipt = false, parse = parseSubmission, receiptRecordId = '', preparationTimeoutMs = 1000,
    replayProblem, omitReceiptRevision = false }: { loseFirstReceipt?: boolean; parse?: typeof parseSubmission;
      receiptRecordId?: string | null; preparationTimeoutMs?: number; omitReceiptRevision?: boolean;
      replayProblem?: 'idempotency.key-reused' | 'idempotency.expired' | 'mutation.conflict' } = {},
) {
  const preparations: unknown[][] = []
  const preparationSignals: AbortSignal[] = []
  const calls: { url: string; method: string | undefined; headers: Record<string, string>; body: unknown }[] = []
  const writes: string[] = []
  const verifiedApplicantIds: string[] = []
  const committed = new Map<string, string>()

  const fetchProduct: typeof fetch = async (target, options) => {
    const url = new URL(String(target))
    const headers = new Headers(options?.headers)
    const body = JSON.parse(String(options?.body))
    calls.push({ url: url.href, method: options?.method, headers: Object.fromEntries(headers), body })
    if (url.pathname !== renewal.path || options?.method !== 'POST' || url.searchParams.get('accessProfile') !== 'licence-holder') {
      throw new Error('The caller changed the checked Action contract.')
    }
    const refuse = (status: number, code: string) => Response.json({
      status, code, detail: 'product-only detail', title: 'BReg refused the request.', traceId,
      type: 'https://id.registrystack.org/problems/registry-breg/' + code.replaceAll('.', '/'),
    }, { status, headers: { 'Content-Type': 'application/problem+json', 'Cache-Control': 'no-store', traceparent } })
    const receipt = () => Response.json({ action: 'renew', applicationId: attemptId,
      results: receiptRecordId === null ? {} : { licence: { recordId: receiptRecordId || body.input.licenceId,
        recordType: 'licence', revision: omitReceiptRevision ? undefined : 2 } },
    }, { headers: { 'Cache-Control': 'no-store', traceparent } })
    const identity = identities.get(headers.get('authorization') ?? '')
    if (!identity || identity.audience !== 'licences') return refuse(401, 'authentication.refused')
    if (identity.actor !== 'human' || identity.client !== 'licence-holder' || identity.profile !== 'licence-holder') {
      return refuse(403, 'profile.not-authorized')
    }
    const record = records.get(body.input.licenceId)
    if (record?.holderRef !== identity.holderRef || body.preconditions.licenceId.ifMatch !== record.ifMatch) {
      return refuse(412, 'precondition.failed')
    }
    if (body.input.newExpiresOn !== newExpiresOn) return refuse(412, 'action.guard-failed')
    const receiptKey = identity.subject + ':' + headers.get('idempotency-key')
    const command = JSON.stringify(body)
    if (committed.has(receiptKey)) {
      if (replayProblem) return refuse(replayProblem === 'idempotency.expired' ? 410 : 409, replayProblem)
      if (committed.get(receiptKey) !== command) return refuse(409, 'idempotency.key-reused')
      return receipt()
    }
    committed.set(receiptKey, command)
    writes.push(body.input.licenceId)
    verifiedApplicantIds.push(identity.holderRef)
    if (loseFirstReceipt && writes.length === 1) throw new Error('Simulated lost product receipt')
    return receipt()
  }

  const handle = createHolderActionHandler({
    kind: 'target',
    path: route,
    preparationTimeoutMs,
    parseSubmission: parse,
    parsePreparation,
    async invoke(credential, command) {
      const { recordId, ifMatch, input, idempotencyKey, signal } = command
      const client = renewalClient(new Transport({ baseUrl: 'https://licences.test', token: () => credential, fetch: fetchProduct }))
      const { data } = await client.invoke('renew', { licenceId: recordId, newExpiresOn: input.newExpiresOn }, {
        accessProfile: 'licence-holder', preconditions: { licenceId: { ifMatch } },
        idempotencyKey,
        signal,
      })
      const receivedRecordId = data.results.licence?.recordId
      if (!receivedRecordId) throw new Error('BReg returned no licence receipt.')
      return { recordId: receivedRecordId }
    },
  }, (value, options) => {
    preparations.push([value])
    preparationSignals.push(options.signal)
    return prepare(value)
  })
  return { handle, preparations, preparationSignals, calls, writes, verifiedApplicantIds }
}

test('preparation receives one projected value and the checked Action receives the holder command', async () => {
  const { handle, preparations, calls, writes } = setup()
  const result = await handle(request())
  assert.equal(result.status, 200)
  assert.deepEqual(await result.json(), { recordId: licenceId })
  assert.deepEqual(preparations, [[{ reviewedExpiresOn }]])
  assert.equal(calls.length, 1)
  const call = calls[0]!
  assert.equal(call.url, 'https://licences.test/v1/actions/renew?accessProfile=licence-holder')
  assert.equal(call.method, 'POST')
  assert.equal(call.headers.authorization, holderAuthorization)
  assert.equal(call.headers['idempotency-key'], attemptId)
  for (const header of ['cookie', 'registry-client', 'x-actor']) assert.equal(call.headers[header], undefined)
  assert.deepEqual(call.body, { input: { licenceId, newExpiresOn }, preconditions: { licenceId: { ifMatch } } })
  assert.deepEqual(writes, [licenceId])
})

test('a missing caller or request outside the declared binding never reaches preparation or BReg', async () => {
  const { handle, preparations, calls } = setup()
  const cases = [
    [request({ authorization: null }), 401],
    [request({ path: route + '/other' }), 404],
    [request({ path: route + '?accessProfile=licence-officer' }), 404],
    [request({ path: '/api/functions/issue' }), 404],
    [request({ body: { ...submission, action: 'issue' } }), 400],
    [request({ body: { ...submission, product: 'other' } }), 400],
    [request({ body: { ...submission, accessProfile: 'licence-officer' } }), 400],
    [request({ body: { ...submission, subject: 'other' } }), 400],
    [request({ body: { ...submission, applicantId: 'holder-b' } }), 400],
    [request({ body: { ...submission, licenceId: licenceId.toUpperCase() } }), 400],
    [request({ key: 'wrong' }), 400],
  ] as const
  for (const [incoming, expected] of cases) assert.equal((await handle(incoming)).status, expected)
  assert.deepEqual(preparations, [])
  assert.deepEqual(calls, [])
})

test('a preparation result outside its projection cannot substitute the target or invoke BReg', async () => {
  const { handle, preparations, calls } = setup(() => ({ newExpiresOn, licenceId: otherLicenceId }))
  assert.equal((await handle(request())).status, 502)
  assert.deepEqual(preparations, [[{ reviewedExpiresOn }]])
  assert.deepEqual(calls, [])
})

test('a preparation result naming an applicant is refused before BReg', async () => {
  // The function cannot choose the person: an applicant ID it hard-codes fails the
  // strict projection, so no Action is dispatched and BReg keeps the holder's authority.
  const { handle, preparations, calls, writes } = setup(() => ({ newExpiresOn, applicantId: 'holder-b' }))
  const result = await handle(request())
  assert.equal(result.status, 502)
  assert.deepEqual(preparations, [[{ reviewedExpiresOn }]])
  assert.deepEqual(calls, [])
  assert.deepEqual(writes, [])
})

test('cancellation before preparation admits no preparation or Action dispatch', async () => {
  const { handle, preparations, calls } = setup()
  const response = await handle(request({ signal: AbortSignal.abort() }))
  assert.equal(response.status, 502)
  assert.deepEqual(preparations, [])
  assert.deepEqual(calls, [])
})

test('cancellation during preparation returns without waiting for the result or dispatching an Action', { timeout: 3000 }, async t => {
  const caller = new AbortController()
  let finish: ((result: unknown) => void) | undefined
  t.after(() => finish?.({ newExpiresOn }))
  const { handle, preparations, calls } = setup(() => new Promise(resolve => {
    finish = resolve
    caller.abort()
  }), { preparationTimeoutMs: 10_000 })
  assert.equal((await handle(request({ signal: caller.signal }))).status, 502)
  assert.deepEqual(preparations, [[{ reviewedExpiresOn }]])
  finish?.({ newExpiresOn })
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(calls, [])
})

test('a late preparation result cannot dispatch an Action after the deadline', { timeout: 3000 }, async () => {
  let finish: ((result: unknown) => void) | undefined
  const { handle, preparations, calls } = setup(() => new Promise(resolve => { finish = resolve }), {
    preparationTimeoutMs: 20,
  })
  assert.equal((await handle(request())).status, 502)
  assert.deepEqual(preparations, [[{ reviewedExpiresOn }]])
  finish?.({ newExpiresOn })
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(calls, [])
})

test('a throwing submission parser returns a fixed refusal before preparation or BReg', async () => {
  const { handle, preparations, calls } = setup(prepareRenewal, {
    parse() { throw new Error('submitted values excluded from the reply') },
  })
  const response = await handle(request())
  assert.equal(response.status, 400)
  assert.doesNotMatch(await response.text(), /submitted values/u)
  assert.deepEqual(preparations, [])
  assert.deepEqual(calls, [])
})

test('absent and oversized bodies are refused before the submission parser', async () => {
  let parsed = 0
  const { handle, preparations, calls } = setup(prepareRenewal, {
    parse() { parsed++; return parseSubmission(submission) },
  })
  const { url, headers, method } = request()
  assert.equal((await handle(new Request(url, { headers, method }))).status, 400)
  assert.equal((await handle(request({ body: 'x'.repeat(32_768) }))).status, 413)
  assert.equal(parsed, 0)
  assert.deepEqual(preparations, [])
  assert.deepEqual(calls, [])
})

test('ambiguous request JSON is refused before the submission parser', async () => {
  let parsed = 0
  const { handle, preparations, calls } = setup(prepareRenewal, {
    parse() { parsed++; return parseSubmission(submission) },
  })
  const { url, headers, method } = request()
  const cases = [
    '{"preconditions":{"licenceId":{"ifMatch":"a","ifM\\u0061tch":"b"}}}',
    '{"input":9007199254740993}',
  ]
  for (const body of cases) assert.equal((await handle(new Request(url, { headers, method, body }))).status, 400)
  assert.equal(parsed, 0)
  assert.deepEqual(preparations, [])
  assert.deepEqual(calls, [])
})

test('synthetic product refusals for subject, actor, role, client, audience, target, or condition stay refusals', async () => {
  const { handle, calls, writes } = setup()
  const refusals = [
    [request({ authorization: 'Bearer synthetic-other-subject' }), 412],
    [request({ authorization: 'Bearer synthetic-agent' }), 403],
    [request({ authorization: 'Bearer synthetic-officer' }), 403],
    [request({ authorization: 'Bearer synthetic-other-client' }), 403],
    [request({ authorization: 'Bearer synthetic-other-audience' }), 401],
    [request({ body: otherSubmission }), 412],
    [request({ authorization: 'Bearer synthetic-other-subject', body: { ...submission, licenceId: otherLicenceId } }), 412],
    [request({ body: { ...submission, preconditions: { licenceId: { ifMatch: '"stale-revision"' } } } }), 412],
  ] as const
  for (const [incoming, expected] of refusals) {
    const response = await handle(incoming)
    assert.equal(response.status, expected)
    assert.doesNotMatch(await response.text(), /product-only detail|synthetic/u)
  }
  assert.equal(calls.length, refusals.length)
  assert.deepEqual(writes, [])
})

test('overlapping requests keep each captured holder and exact target together', async () => {
  const { handle, calls, writes } = setup()
  const [first, second] = await Promise.all([
    handle(request()),
    handle(request({ authorization: 'Bearer synthetic-other-subject', body: otherSubmission })),
  ])
  assert.deepEqual([first.status, second.status], [200, 200])
  assert.deepEqual(await first.json(), { recordId: licenceId })
  assert.deepEqual(await second.json(), { recordId: otherLicenceId })
  assert.deepEqual(calls.map(call => call.headers.authorization).sort(),
    [holderAuthorization, 'Bearer synthetic-other-subject'].sort())
  assert.deepEqual(writes.sort(), [licenceId, otherLicenceId].sort())
})

test('a product refusal of the prepared value stays a refusal', async () => {
  const { handle, calls, writes } = setup(() => ({ newExpiresOn: '2031-07-01' }))
  const response = await handle(request())
  assert.equal(response.status, 412)
  assert.deepEqual(await response.json(), { message: 'BReg refused the request.' })
  assert.equal(calls.length, 1)
  assert.deepEqual(writes, [])
})

test('a product receipt missing the exact record leaves the original attempt unresolved', async () => {
  for (const receiptRecordId of [otherLicenceId, null]) {
    const { handle, calls } = setup(prepareRenewal, { receiptRecordId })
    const response = await handle(request())
    assert.equal(response.status, 502)
    assert.deepEqual(await response.json(), {
      code: 'holder-action.outcome-unresolved', message: 'The Action outcome is unconfirmed. Keep the original attempt.',
    })
    assert.equal(calls.length, 1)
    assert.equal(calls[0]?.headers['idempotency-key'], attemptId)
  }
})

if (medicalOpenApi) {
  test('the generated client refuses a receipt that names the exact record without the required revision', async () => {
    const { handle, calls } = setup(prepareRenewal, { omitReceiptRevision: true })
    const response = await handle(request())
    assert.equal(response.status, 502)
    assert.deepEqual(await response.json(), {
      code: 'holder-action.outcome-unresolved', message: 'The Action outcome is unconfirmed. Keep the original attempt.',
    })
    assert.equal(calls.length, 1)
  })
}

test('after a lost product receipt the renewed holder credential reuses the same command and reads back one effect', async () => {
  const { handle, calls, preparations, writes } = setup(prepareRenewal, { loseFirstReceipt: true })
  const first = await handle(request())
  assert.equal(first.status, 502)
  assert.doesNotMatch(await first.text(), /Simulated/u)
  const retry = await handle(request({ authorization: 'Bearer synthetic-holder-renewed' }))
  assert.equal(retry.status, 200)
  assert.deepEqual(await retry.json(), { recordId: licenceId })
  assert.equal(calls.length, 2)
  const [firstCall, secondCall] = calls
  assert.ok(firstCall && secondCall)
  assert.equal(firstCall.headers.authorization, holderAuthorization)
  assert.deepEqual(secondCall, { ...firstCall, headers: { ...firstCall.headers, authorization: 'Bearer synthetic-holder-renewed' } })
  assert.deepEqual(preparations, [[{ reviewedExpiresOn }], [{ reviewedExpiresOn }]])
  assert.deepEqual(writes, [licenceId])
})

test('a spent key leaves the original attempt unresolved without dispatching with a new key', async () => {
  for (const [status, replayProblem] of [[409, 'idempotency.key-reused'], [410, 'idempotency.expired']] as const) {
    const { handle, calls, writes } = setup(prepareRenewal, { loseFirstReceipt: true, replayProblem })
    const first = await handle(request())
    assert.equal(first.status, 502)
    const retry = await handle(request({ authorization: 'Bearer synthetic-holder-renewed' }))
    assert.equal(retry.status, status)
    assert.deepEqual(await retry.json(), {
      code: 'holder-action.outcome-unresolved', message: 'The Action outcome is unconfirmed. Keep the original attempt.',
    })
    assert.deepEqual(calls.map(call => call.headers['idempotency-key']), [attemptId, attemptId])
    assert.deepEqual(writes, [licenceId])
  }
})

test('an ordinary product conflict keeps its refusal response', async () => {
  const { handle, writes } = setup(prepareRenewal, { replayProblem: 'mutation.conflict' })
  assert.equal((await handle(request())).status, 200)
  const conflict = await handle(request())
  assert.equal(conflict.status, 409)
  assert.deepEqual(await conflict.json(), { message: 'BReg refused the request.' })
  assert.deepEqual(writes, [licenceId])
})

test('a target submission needs a string UUID record and a strong condition', async () => {
  for (const [name, parse] of [
    ['weak condition', (value: unknown) => ({ ...parseSubmission(value)!, ifMatch: 'W/"reviewed-revision"' })],
    ['unquoted condition', (value: unknown) => ({ ...parseSubmission(value)!, ifMatch: 'reviewed-revision' })],
    // A one-element array stringifies to a valid value, so only the type check refuses it.
    ['array record', (value: unknown) => {
      const parsed = parseSubmission(value)!
      return { ...parsed, recordId: [parsed.recordId] as unknown as string }
    }],
    ['array condition', (value: unknown) => {
      const parsed = parseSubmission(value)!
      return { ...parsed, ifMatch: [parsed.ifMatch] as unknown as string }
    }],
  ] as const) {
    const { handle, preparations, calls } = setup(prepareRenewal, { parse })
    assert.equal((await handle(request())).status, 400, name)
    assert.deepEqual([preparations.length, calls.length], [0, 0], name)
  }
})
