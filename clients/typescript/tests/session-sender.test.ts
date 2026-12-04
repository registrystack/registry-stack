import test from 'node:test'
import assert from 'node:assert/strict'
import { RegistryError, Transport, describeError, type Operation } from '../core.ts'

// The session part sends some calls itself and answers its own failures as marked Session problems.
const baseUrl = 'https://registry.example.org'
const read: Operation = { method: 'GET', path: '/v1/items', responses: {
  200: [{ mediaType: 'application/json', mode: 'json' }],
} }
const write: Operation = { ...read, method: 'POST', keyed: true, mutating: true, requestMediaType: 'application/json',
  problemValidators: { default: () => true } }
const sessionType = 'https://id.registrystack.org/problems/registry-platform/session/'
const busySentence = 'The service is busy or unavailable, so try again shortly.'

type Kind = 'busy' | 'upstream-unavailable' | 'upstream-timeout' | 'request-timeout'
const statusOf: Record<Kind, number> = { busy: 503, 'upstream-unavailable': 502, 'upstream-timeout': 504, 'request-timeout': 408 }

function senderAnswer(kind: Kind, { marked = true, retryAfter }: { marked?: boolean; retryAfter?: string } = {}) {
  const status = statusOf[kind]
  const headers: Record<string, string> = { 'content-type': 'application/problem+json' }
  if (marked) headers['registry-session-answer'] = '1'
  if (retryAfter !== undefined) headers['retry-after'] = retryAfter
  return new Response(JSON.stringify({ type: sessionType + kind, title: 'Session', status, code: 'session.' + kind }), { status, headers })
}

function server(answers: Array<() => Response>, token?: () => string) {
  let calls = 0
  const keys: Array<string | null> = []
  const fetch: typeof globalThis.fetch = async (_url, init) => {
    keys.push(new Headers(init?.headers).get('idempotency-key'))
    const answer = answers[Math.min(calls, answers.length - 1)]!
    calls += 1
    return answer()
  }
  return { transport: new Transport({ baseUrl, fetch, token }), calls: () => calls, keys }
}

async function failure(promise: Promise<unknown>): Promise<RegistryError> {
  const error = await promise.then(() => assert.fail('expected a failure'), (caught: unknown) => caught)
  assert.ok(error instanceof RegistryError, String(error))
  return error
}

test('each marked sender answer is a busy outcome that keeps the problem', async () => {
  for (const kind of Object.keys(statusOf) as Kind[]) {
    const { transport, calls } = server([() => senderAnswer(kind)])
    const error = await failure(transport.call(read))
    assert.deepEqual([error.kind, error.reason, error.status, error.code, error.outcomeUnknown],
      ['unreachable', 'busy', statusOf[kind], 'session.' + kind, false], kind)
    assert.equal(error.problem?.type, sessionType + kind)
    assert.equal(describeError(error), busySentence)
    // Without Retry-After, a read is not tried again.
    assert.equal(calls(), 1, kind)
  }
})

test('a busy read is tried once more after Retry-After', async () => {
  const { transport, calls } = server([() => senderAnswer('busy', { retryAfter: '1' }), () => Response.json({ ok: true })])
  const started = Date.now()
  const answer = await transport.call<{ ok: boolean }>(read)
  assert.deepEqual(answer.data, { ok: true })
  assert.equal(calls(), 2)
  assert.ok(Date.now() - started >= 900)
})

test('a read is tried again only once, and waits at most 2 seconds', async () => {
  const { transport, calls } = server([() => senderAnswer('busy', { retryAfter: '30' })])
  const started = Date.now()
  const error = await failure(transport.call(read))
  const waited = Date.now() - started
  assert.equal(error.reason, 'busy')
  assert.equal(error.retryAfterSeconds, 30)
  assert.equal(calls(), 2)
  assert.ok(waited >= 1900 && waited < 3000, String(waited))
})

test('a read whose Retry-After outlasts the time left is not tried again', async () => {
  let calls = 0
  const fetch: typeof globalThis.fetch = async () => { calls += 1; return senderAnswer('busy', { retryAfter: '2' }) }
  const transport = new Transport({ baseUrl, fetch, timeoutMs: 1500 })
  const started = Date.now()
  const error = await failure(transport.call(read))
  assert.deepEqual([error.reason, error.retryAfterSeconds, calls], ['busy', 2, 1])
  assert.ok(Date.now() - started < 500)
})

test('the wait and the second attempt share the whole call\'s timeout', async () => {
  let calls = 0
  // The second attempt never answers; only the call's deadline ends it.
  const fetch: typeof globalThis.fetch = async (_url, init) => {
    calls += 1
    if (calls === 1) return senderAnswer('busy', { retryAfter: '1' })
    return new Promise((_resolve, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal!.reason), { once: true }))
  }
  const transport = new Transport({ baseUrl, fetch, timeoutMs: 1500 })
  const started = Date.now()
  const error = await failure(transport.call(read))
  const took = Date.now() - started
  assert.deepEqual([error.reason, calls], ['timeout', 2])
  assert.ok(took >= 1400 && took < 1900, String(took))
})

test('a busy pause that ends late leaves no time for a second attempt', async () => {
  let calls = 0
  const fetch: typeof globalThis.fetch = async () => {
    calls += 1
    // The pause's timer fires only after the call's deadline, as on a busy page.
    setTimeout(() => { const until = Date.now() + 700; while (Date.now() < until) { /* hold the event loop */ } }, 900)
    return senderAnswer('busy', { retryAfter: '1' })
  }
  const transport = new Transport({ baseUrl, fetch, timeoutMs: 1500 })
  const error = await failure(transport.call(read))
  assert.deepEqual([error.reason, calls], ['busy', 1])
})

test('the caller\'s signal ends the wait before the second attempt', async () => {
  const { transport, calls } = server([() => senderAnswer('busy', { retryAfter: '2' })])
  const controller = new AbortController()
  setTimeout(() => controller.abort(), 100)
  const started = Date.now()
  const error = await failure(transport.call(read, { signal: controller.signal }))
  assert.equal(error.reason, 'aborted')
  assert.equal(calls(), 1)
  assert.ok(Date.now() - started < 1000)
})

test('a write is never tried again by the client, and the caller retries under the same key', async () => {
  for (const [kind, unknown] of [['busy', false], ['request-timeout', false], ['upstream-unavailable', true], ['upstream-timeout', true]] as const) {
    const { transport, calls, keys } = server([() => senderAnswer(kind, { retryAfter: '1' })])
    const error = await failure(transport.call(write, { body: {}, idempotencyKey: 'attempt-1' }))
    assert.deepEqual([error.reason, error.outcomeUnknown, error.idempotencyKey, calls()], ['busy', unknown, 'attempt-1', 1], kind)
    assert.deepEqual(keys, ['attempt-1'])
  }
})

test('an unmarked 502, 503 or 504 and a server client\'s answer stay as they were', async () => {
  for (const kind of ['busy', 'upstream-unavailable', 'upstream-timeout'] as const) {
    const unmarked = server([() => senderAnswer(kind, { marked: false, retryAfter: '1' })])
    const error = await failure(unmarked.transport.call(read))
    assert.deepEqual([error.kind, error.reason, unmarked.calls()], ['unreachable', 'status', 1], kind)
    const withToken = server([() => senderAnswer(kind, { retryAfter: '1' })], () => 'fixture')
    const serverError = await failure(withToken.transport.call(read))
    assert.deepEqual([serverError.reason, withToken.calls()], ['status', 1], kind)
  }
})

test('a marked answer whose problem does not match its status is not a sender answer', async () => {
  const { transport } = server([() => new Response(JSON.stringify({ type: sessionType + 'busy', status: 502, code: 'session.busy' }),
    { status: 503, headers: { 'content-type': 'application/problem+json', 'registry-session-answer': '1' } })])
  const error = await failure(transport.call(read))
  assert.equal(error.reason, 'status')
})
