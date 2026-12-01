import assert from 'node:assert/strict'
import test from 'node:test'
import { Transport, type Operation } from '../core.ts'
import { createHolderActionHandler } from '../holder-function.ts'

const route = '/api/functions/renew'
const licenceId = 'c137aa49-8a74-4d63-9f38-47fde38b2949'
const otherLicenceId = 'a4d5b3fe-eaf4-456e-ae33-9ef6b85fa4b2'
const reviewedExpiresOn = '2027-06-30'
const newExpiresOn = '2028-06-30'
const ifMatch = '"reviewed-revision"'
const otherIfMatch = '"other-reviewed-revision"'
const idempotencyKey = '08114403-75d2-48d3-961a-5d4fb8b19687'
const holderAuthorization = 'Bearer synthetic-holder'
const submission = { licenceId, reviewedExpiresOn, preconditions: { licenceId: { ifMatch } } }
const holder = { subject: 'person-a', holderRef: 'holder-a', actor: 'human', client: 'licence-holder',
  profile: 'licence-holder', audience: 'licences' }
const identities = new Map([
  [holderAuthorization, holder],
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
  problemValidators: { default: value => exactObject(value, ['code', 'detail', 'status']) },
  responses: { 200: [{ mode: 'json', mediaType: 'application/json' }] },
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

function request(options: { path?: string; authorization?: string | null; body?: unknown; key?: string } = {}) {
  const { path = route, authorization = holderAuthorization, body = submission, key = idempotencyKey } = options
  const headers = new Headers({
    'Content-Type': 'application/json', 'Idempotency-Key': key,
    'Registry-Client': 'page', Cookie: 'synthetic-cookie', 'X-Actor': 'synthetic-spoofed-actor',
  })
  if (authorization !== null) headers.set('Authorization', authorization)
  return new Request('https://service.test' + path, { method: 'POST', headers, body: JSON.stringify(body) })
}

function prepareRenewal({ reviewedExpiresOn }: { reviewedExpiresOn: string }) {
  const year = Number(reviewedExpiresOn.slice(0, 4))
  return { newExpiresOn: String(year + 1) + reviewedExpiresOn.slice(4) }
}

function setup(prepare: (input: { reviewedExpiresOn: string }) => unknown = prepareRenewal,
  { loseFirstReceipt = false, parse = parseSubmission, receiptRecordId = '' } = {},
) {
  const preparations: unknown[][] = []
  const calls: { url: string; method: string | undefined; headers: Record<string, string>; body: unknown }[] = []
  const writes: string[] = []
  const committed = new Map<string, string>()

  const fetchProduct: typeof fetch = async (target, options) => {
    const url = new URL(String(target))
    const headers = new Headers(options?.headers)
    const body = JSON.parse(String(options?.body))
    calls.push({ url: url.href, method: options?.method, headers: Object.fromEntries(headers), body })
    if (url.pathname !== renewal.path || options?.method !== 'POST' || url.searchParams.get('accessProfile') !== 'licence-holder') {
      throw new Error('The caller changed the checked Action contract.')
    }
    const refuse = (status: number, code = 'synthetic.refusal') => Response.json({ status, code, detail: 'product-only detail' },
      { status, headers: { 'Content-Type': 'application/problem+json' } })
    const identity = identities.get(headers.get('authorization') ?? '')
    if (!identity || identity.audience !== 'licences') return refuse(401)
    if (identity.actor !== 'human' || identity.client !== 'licence-holder' || identity.profile !== 'licence-holder') return refuse(403)
    const record = records.get(body.input.licenceId)
    if (record?.holderRef !== identity.holderRef || body.preconditions.licenceId.ifMatch !== record.ifMatch) return refuse(412)
    if (body.input.newExpiresOn !== newExpiresOn) return refuse(412, 'synthetic.guard')
    const receiptKey = identity.subject + ':' + headers.get('idempotency-key')
    const command = JSON.stringify(body)
    if (committed.has(receiptKey)) {
      if (committed.get(receiptKey) !== command) return refuse(409)
      return Response.json({ recordId: body.input.licenceId })
    }
    committed.set(receiptKey, command)
    writes.push(body.input.licenceId)
    if (loseFirstReceipt && writes.length === 1) throw new Error('Simulated lost product receipt')
    return Response.json({ recordId: receiptRecordId || body.input.licenceId, detail: 'product-only detail' })
  }

  const handle = createHolderActionHandler({
    path: route,
    parseSubmission: parse,
    parsePreparation,
    async invoke(credential, command) {
      const { recordId, ifMatch, input, idempotencyKey, signal } = command
      const client = new Transport({ baseUrl: 'https://licences.test', token: () => credential, fetch: fetchProduct })
      const { data } = await client.call<{ recordId: string }>(renewal, {
        query: { accessProfile: 'licence-holder' },
        body: { input: { licenceId: recordId, newExpiresOn: input.newExpiresOn }, preconditions: { licenceId: { ifMatch } } },
        idempotencyKey,
        signal,
      })
      return data
    },
  }, (...args) => {
    preparations.push(args)
    return prepare(...args)
  })
  return { handle, preparations, calls, writes }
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
  assert.equal(call.headers['idempotency-key'], idempotencyKey)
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

test('the owning product refuses a wrong subject, actor, role, client, audience, target, or condition', async () => {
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

test('a product receipt for a different record leaves the original attempt unconfirmed', async () => {
  const { handle, calls } = setup(prepareRenewal, { receiptRecordId: otherLicenceId })
  const response = await handle(request())
  assert.equal(response.status, 502)
  assert.doesNotMatch(await response.text(), new RegExp(otherLicenceId, 'u'))
  assert.equal(calls.length, 1)
})

test('after a lost product receipt the same renewal prepares the same command and reads back one effect', async () => {
  const { handle, calls, preparations, writes } = setup(prepareRenewal, { loseFirstReceipt: true })
  const first = await handle(request())
  assert.equal(first.status, 502)
  assert.doesNotMatch(await first.text(), /Simulated/u)
  const retry = await handle(request())
  assert.equal(retry.status, 200)
  assert.deepEqual(await retry.json(), { recordId: licenceId })
  assert.equal(calls.length, 2)
  assert.deepEqual(calls[0], calls[1])
  assert.deepEqual(preparations, [[{ reviewedExpiresOn }], [{ reviewedExpiresOn }]])
  assert.deepEqual(writes, [licenceId])
})
