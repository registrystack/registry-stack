import test, { type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { RegistryError, UnresolvedFunctionAttemptError, createFunctionInvoker, describeError, type FunctionInvokerOptions } from '../core.ts'

// A page calls its service's functions on its own origin, through the session service, which answers
// some calls itself with its marked problems.
const origin = 'https://service.example.org'
const paths = { renew: '/api/functions/renew', 'list-queue': '/api/functions/list-queue' } as const
const sessionType = 'https://id.registrystack.org/problems/registry-platform/session/'
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u

type Seen = { url: string; method: string; headers: Headers; credentials?: RequestCredentials; redirect?: RequestRedirect; body: unknown }

function onPage(t: TestContext) {
  const page = globalThis as { location?: unknown }
  const before = page.location
  page.location = { origin }
  t.after(() => { page.location = before })
}

function sessionAnswer(kind: string, status: number, { marked = true, retryAfter }: { marked?: boolean; retryAfter?: string } = {}) {
  const headers: Record<string, string> = { 'content-type': 'application/problem+json' }
  if (marked) headers['registry-session-answer'] = '1'
  if (retryAfter !== undefined) headers['retry-after'] = retryAfter
  return new Response(JSON.stringify({ type: sessionType + kind, title: 'Session', status, code: 'session.' + kind }), { status, headers })
}

function invoker(t: TestContext, answers: Array<() => Response | Promise<Response>>, options: Omit<FunctionInvokerOptions, 'fetch'> = {}) {
  onPage(t)
  const seen: Seen[] = []
  const fetch: typeof globalThis.fetch = async (url, init) => {
    seen.push({ url: String(url), method: init?.method ?? 'GET', headers: new Headers(init?.headers), credentials: init?.credentials,
      redirect: init?.redirect, body: init?.body })
    const answer = answers[Math.min(seen.length - 1, answers.length - 1)]!
    return answer()
  }
  return { functions: createFunctionInvoker(paths, { ...options, fetch }), seen }
}

async function failure(promise: Promise<unknown>): Promise<RegistryError> {
  const error = await promise.then(() => assert.fail('expected a failure'), (caught: unknown) => caught)
  assert.ok(error instanceof RegistryError, String(error))
  return error
}

const functionType = 'https://id.registrystack.org/problems/registry-platform/function/'
const traceId = '0af7651916cd43dd8448eb211c80319c'
function functionAnswer(code: string, status: number, outcomeUnknown: boolean, fields: Record<string, unknown> = {}) {
  return Response.json({ type: functionType + code, code: 'function.' + code, status, outcomeUnknown, traceId, ...fields }, {
    status, headers: { 'content-type': 'application/problem+json', 'registry-call-id': traceId, 'retry-after': '1' },
  })
}

test('a page attempt retains its uncertain key until a successful replay', async t => {
  const { functions, seen } = invoker(t, [
    () => functionAnswer('not-started', 503, false),
    () => functionAnswer('failed', 500, true),
    () => functionAnswer('product-refused', 422, false),
    () => Response.json({ ok: 'sample' }, { headers: { 'registry-call-id': traceId } }),
    () => new Response(null, { status: 204 }),
  ])
  const renew = functions.attempt('renew')
  const options = { path: '/item?existing=1', query: { mode: 'dry run' }, body: { licence: 'sample' }, headers: { 'x-test': 'kept' } }
  const first = await renew(options)
  assert.deepEqual([first.ok, first.status, first.callId, first.problem?.outcomeUnknown], [false, 500, traceId, true])
  assert.equal((await renew(options)).status, 422)
  assert.deepEqual(await renew(options), { ok: true, status: 200, data: { ok: 'sample' }, callId: traceId, outcomeUnknown: false })
  assert.equal((await renew(options)).status, 204)
  const keys = seen.map(call => call.headers.get('idempotency-key'))
  assert.match(keys[0] ?? '', uuid)
  assert.deepEqual(keys.slice(0, 4), Array(4).fill(keys[0]))
  assert.notEqual(keys[4], keys[0])
  assert.ok(seen.every(call => call.headers.get('registry-client') === 'page' && call.credentials === 'same-origin'))
  assert.equal(seen[0]!.url, origin + '/api/functions/renew/item?existing=1&mode=dry+run')
  assert.equal(seen[0]!.body, JSON.stringify(options.body))
})

test('a correlated refusal about a retry cannot settle the earlier write', async t => {
  for (const [code, status] of [['product-refused', 422], ['busy', 503]] as const) {
    const { functions, seen } = invoker(t, [
      () => { throw new TypeError('The answer was lost.') },
      () => functionAnswer(code, status, false),
      () => new Response(null, { status: 204 }),
      () => new Response(null, { status: 204 }),
    ])
    const renew = functions.attempt('renew')
    const request = { body: { licence: 'sample' } }
    assert.equal((await renew(request)).status, 0)
    assert.equal((await renew(request)).problem?.outcomeUnknown, false)
    assert.equal((await renew(request)).ok, true)
    assert.equal((await renew(request)).ok, true)
    const keys = seen.map(call => call.headers.get('idempotency-key'))
    assert.match(keys[0] ?? '', uuid)
    assert.deepEqual(keys.slice(0, 3), Array(3).fill(keys[0]))
    assert.notEqual(keys[3], keys[0])
  }
})

test('a success on another method or path cannot settle an unresolved request', async t => {
  const write = { method: 'POST', path: '/record', body: { licence: 'sample' } }
  for (const [label, other] of [
    ['method', { method: 'GET', path: '/record' }],
    ['subpath', { ...write, path: '/other' }],
    ['path case', { ...write, path: '/Record' }],
    ['encoded path', { ...write, path: '/%72ecord' }],
    ['query', { ...write, query: { mode: 'dry-run' } }],
  ] as const) {
    await t.test(label, async t => {
      const { functions, seen } = invoker(t, [
        () => { throw new TypeError('The answer was lost.') },
        () => new Response(null, { status: 204 }),
      ])
      const renew = functions.attempt('renew')
      assert.equal((await renew(write)).status, 0)
      assert.equal((await renew(other)).ok, true)
      assert.equal((await renew(write)).ok, true)
      assert.equal((await renew(write)).ok, true)
      const keys = seen.map(call => call.headers.get('idempotency-key'))
      assert.match(keys[0] ?? '', uuid)
      assert.equal(keys[2], keys[0])
      assert.notEqual(keys[1], keys[0])
      assert.notEqual(keys[3], keys[0])
    })
  }
})

test('replay keys use the serialized function target', async t => {
  const { functions, seen } = invoker(t, [
    () => { throw new TypeError('The answer was lost.') },
    () => new Response(null, { status: 204 }),
  ])
  const renew = functions.attempt('renew')
  assert.equal((await renew({ path: '/record?' })).ok, false)
  assert.equal((await renew({ path: '/record' })).ok, true)
  assert.equal(seen[0]!.headers.get('idempotency-key'), seen[1]!.headers.get('idempotency-key'))
  assert.equal((await renew({ path: '/record?a=1&b=2' })).ok, true)
  assert.equal((await renew({ path: '/record?b=2&a=1' })).ok, true)
  assert.notEqual(seen[2]!.headers.get('idempotency-key'), seen[3]!.headers.get('idempotency-key'))
})

test('a changed body waits for an in-flight request to finish', async t => {
  let started!: () => void
  const inFlight = new Promise<void>(resolve => { started = resolve })
  let finish!: (response: Response) => void
  const answer = new Promise<Response>(resolve => { finish = resolve })
  const { functions, seen } = invoker(t, [
    () => { started(); return answer },
    () => new Response(null, { status: 204 }),
  ])
  const renew = functions.attempt('renew')
  const pending = renew({ body: { name: 'Original' } })
  try {
    await inFlight
    for (const abandonUnresolved of [false, true]) {
      await assert.rejects(renew({ body: { name: 'Other' }, abandonUnresolved }), {
        name: 'UnresolvedFunctionAttemptError',
        code: 'client.unresolved-function-attempt',
        message: 'The earlier request is still in progress. Wait for it to finish.',
        detail: 'The earlier request is still in progress. Wait for it to finish.',
      })
    }
    assert.equal(seen.length, 1)
  } finally {
    finish(new Response(null, { status: 204 }))
    assert.equal((await pending).ok, true)
  }
  assert.equal((await renew({ body: { name: 'Other' } })).ok, true)
})

test('a changed body cannot settle an unresolved request without an explicit abandonment', async t => {
  for (const abandon of [false, true]) {
    const { functions, seen } = invoker(t, [
      () => { throw new TypeError('The answer was lost.') },
      () => new Response(null, { status: 204 }),
    ])
    const renew = functions.attempt('renew')
    const original = { body: { name: 'Original' } }
    const changed = { body: { name: 'Corrected' } }
    assert.equal((await renew(original)).outcomeUnknown, true)
    await assert.rejects(renew(changed), error => error instanceof UnresolvedFunctionAttemptError
      && error.code === 'client.unresolved-function-attempt'
      && error.outcomeUnknown && /earlier attempt may have gone through/u.test(error.message))
    await assert.rejects(renew({ ...changed, abandonUnresolved: 'false' as unknown as boolean }),
      { code: 'client.unresolved-function-attempt' })
    assert.equal(seen.length, 1)
    assert.equal((await (abandon ? renew({ ...changed, abandonUnresolved: true }) : renew(original))).ok, true)
    const key = (index: number) => seen[index]!.headers.get('idempotency-key')
    assert.equal(key(0) === key(1), !abandon)
    assert.equal((await renew(changed)).ok, true)
    assert.notEqual(key(2), key(1))
  }
})

test('multipart replay compares stable fields and file contents', async t => {
  const { functions, seen } = invoker(t, [
    () => { throw new TypeError('The answer was lost.') },
    () => new Response(null, { status: 204 }),
  ])
  const renew = functions.attempt('renew')
  const form = (content: string) => {
    const data = new FormData()
    data.append('name', 'Same')
    data.append('name', 'Again')
    data.append('document', new File([content], 'details.txt', { type: 'text/plain' }))
    return data
  }
  assert.equal((await renew({ body: form('original') })).outcomeUnknown, true)
  await assert.rejects(renew({ body: form('changed') }), { code: 'client.unresolved-function-attempt' })
  assert.equal(seen.length, 1)
  assert.equal((await renew({ body: form('original') })).ok, true)
  assert.equal(seen[1]!.headers.get('idempotency-key'), seen[0]!.headers.get('idempotency-key'))
})

test('a page read retries a network failure before headers and settles only on success', async t => {
  const network = () => { throw new TypeError('offline') }
  const finished = () => new Response(null, { status: 204 })
  for (const method of ['GET', 'HEAD']) {
    await t.test(method, async t => {
      for (const refused of [false, true]) {
        const { functions, seen } = invoker(t, [network, refused ? () => sessionAnswer('refused', 403) : finished, finished])
        const renew = functions.attempt('renew')
        const answer = await renew({ method })
        assert.deepEqual([answer.status, answer.outcomeUnknown, seen.length], [refused ? 403 : 204, refused, 2])
        const firstKey = seen[0]!.headers.get('idempotency-key')
        assert.match(firstKey ?? '', uuid)
        assert.equal(seen[1]!.headers.get('idempotency-key'), firstKey)
        assert.equal((await renew({ method })).status, 204)
        assert.equal(seen[2]!.headers.get('idempotency-key') === firstKey, refused)
        assert.equal((await renew({ method })).status, 204)
        assert.notEqual(seen[3]!.headers.get('idempotency-key'), seen[2]!.headers.get('idempotency-key'))
      }
    })
  }
  const { functions, seen } = invoker(t, [network, finished])
  const posted = await functions.attempt('renew')({ method: 'POST' })
  assert.deepEqual([posted.status, posted.outcomeUnknown, seen.length], [0, true, 1])
})

test('an admission refusal or an unclassified 4xx cannot settle an earlier write', async t => {
  const busy = () => sessionAnswer('busy', 503, { retryAfter: '1' })
  const notStarted = () => {
    const answer = functionAnswer('not-started', 503, false)
    answer.headers.set('retry-after', '0')
    return answer
  }
  const finished = () => new Response(null, { status: 204 })
  for (const [label, refused, status, sends] of [
    ['busy', busy, 503, 2],
    ['not started', notStarted, 503, 2],
    ['request refused before dispatch', () => functionAnswer('body-too-large', 413, false), 413, 1],
    ['upload timed out', () => functionAnswer('timeout', 504, false), 504, 1],
    ['Session admission timed out', () => sessionAnswer('coordinator-timeout', 504), 504, 1],
    ['unclassified 4xx', () => new Response(null, { status: 403 }), 403, 1],
  ] as const) {
    await t.test(label, async t => {
      if (label === 'busy') t.mock.timers.enable({ apis: ['setTimeout'] })
      let markRefusal!: () => void
      const reachedRefusal = new Promise<void>(resolve => { markRefusal = resolve })
      const { functions, seen } = invoker(t, [
        () => { throw new TypeError('The answer was lost.') },
        ...Array.from({ length: sends }, () => () => { markRefusal(); return refused() }),
        finished, finished,
      ])
      const renew = functions.attempt('renew')
      const request = { body: { licence: 'sample' } }
      assert.equal((await renew(request)).status, 0)
      const pending = renew(request)
      if (label === 'busy') {
        await reachedRefusal
        await new Promise<void>(setImmediate)
        assert.equal(seen.length, 2)
        t.mock.timers.tick(1000)
      }
      assert.equal((await pending).status, status)
      assert.equal(seen.length, 1 + sends)
      assert.equal((await renew(request)).status, 204)
      assert.equal((await renew({ body: { licence: 'next' } })).status, 204)
      const keys = seen.map(call => call.headers.get('idempotency-key'))
      assert.match(keys[0] ?? '', uuid)
      assert.deepEqual(keys.slice(0, -1), Array(2 + sends).fill(keys[0]))
      assert.notEqual(keys.at(-1), keys[0])
    })
  }
})

test('a page attempt retries a known refusal once under the same key and caps the wait', async t => {
  for (const [label, response] of [
    ['Session busy', () => sessionAnswer('busy', 503, { retryAfter: '60' })],
    ['function not started', () => {
      const answer = functionAnswer('not-started', 503, false)
      answer.headers.set('retry-after', '60')
      return answer
    }],
  ] as const) {
    await t.test(label, async t => {
      t.mock.timers.enable({ apis: ['setTimeout'] })
      const { functions, seen } = invoker(t, [response, response], { timeoutMs: 5000 })
      const pending = functions.attempt('renew')()
      await new Promise<void>(setImmediate)
      t.mock.timers.tick(1999)
      await new Promise<void>(setImmediate)
      assert.equal(seen.length, 1)
      t.mock.timers.tick(1)
      await new Promise<void>(setImmediate)
      assert.equal(seen.length, 2)
      assert.equal((await pending).status, 503)
      assert.equal(seen[0]!.headers.get('idempotency-key'), seen[1]!.headers.get('idempotency-key'))
    })
  }
})

test('a page attempt returns a refusal when it is uncertain or the wait cannot fit', async t => {
  for (const response of [
    () => sessionAnswer('busy', 503, { marked: false, retryAfter: '0' }),
    () => sessionAnswer('busy', 503),
    () => sessionAnswer('busy', 503, { retryAfter: '60' }),
    () => functionAnswer('not-started', 503, true),
  ]) {
    const { functions, seen } = invoker(t, [response], { timeoutMs: 1500 })
    assert.equal((await functions.attempt('renew')()).status, 503)
    assert.equal(seen.length, 1)
  }
})

test('a page attempt confirms sign-out on the session me route', async t => {
  for (const [expired, confirmation, signedOut] of [
    [() => functionAnswer('sign-in-expired', 401, false), 401, true],
    [() => sessionAnswer('expired', 401), 200, undefined],
    [() => sessionAnswer('expired', 401, { marked: false }), null, undefined],
  ] as const) {
    const { functions, seen } = invoker(t, [expired, () => new Response(null, { status: confirmation ?? 200 })])
    const answer = await functions.attempt('renew')()
    assert.equal(answer.status, 401)
    assert.equal(answer.signedOut, signedOut)
    assert.equal(seen.length, confirmation === null ? 1 : 2)
    if (confirmation !== null) {
      assert.deepEqual([seen[1]!.url, seen[1]!.method, seen[1]!.credentials,
        seen[1]!.headers.get('registry-client'), seen[1]!.headers.get('idempotency-key')],
      [origin + '/session/me', 'GET', 'same-origin', 'page', null])
    }
  }
})

test('a function call goes to its own path on the page origin, as the page client sends its calls', async t => {
  const { functions, seen } = invoker(t, [() => Response.json({ recordId: 'r-1' }), () => new Response(null, { status: 204 })])
  const answer = await functions.invoke('renew', { body: { licenceId: 'l-1' } })
  assert.deepEqual([answer.status, answer.data], [200, { recordId: 'r-1' }])
  const [call] = seen
  assert.equal(call!.url, origin + '/api/functions/renew')
  assert.deepEqual([call!.method, call!.credentials, call!.redirect], ['POST', 'same-origin', 'manual'])
  assert.equal(call!.headers.get('registry-client'), 'page')
  assert.equal(call!.headers.get('content-type'), 'application/json')
  assert.equal(call!.body, '{"licenceId":"l-1"}')
  assert.match(call!.headers.get('idempotency-key') ?? '', uuid)
  assert.equal(answer.idempotencyKey, call!.headers.get('idempotency-key'))
  // Each call is a new attempt with its own key.
  const second = await functions.invoke('renew')
  assert.deepEqual([second.status, second.data], [204, undefined])
  assert.notEqual(seen[1]!.headers.get('idempotency-key'), call!.headers.get('idempotency-key'))
  assert.equal(seen[1]!.body, undefined)
})

test('a read sends no key, and a call may name a path and query below its function', async t => {
  const { functions, seen } = invoker(t, [() => new Response('ready', { headers: { 'content-type': 'text/plain; charset=utf-8' } }),
    () => new Response(new Uint8Array([1, 2]), { headers: { 'content-type': 'application/pdf' } })])
  const answer = await functions.invoke('list-queue', { method: 'GET', path: '/items/7?view=summary', headers: { accept: 'text/plain' } })
  assert.equal(answer.data, 'ready')
  assert.equal(answer.idempotencyKey, undefined)
  assert.equal(seen[0]!.url, origin + '/api/functions/list-queue/items/7?view=summary')
  assert.deepEqual([seen[0]!.method, seen[0]!.headers.get('idempotency-key'), seen[0]!.headers.get('accept')], ['GET', null, 'text/plain'])
  const bytes = await functions.invoke('list-queue', { method: 'GET', path: '?format=pdf' })
  assert.deepEqual(bytes.data, { bytes: new Uint8Array([1, 2]), mediaType: 'application/pdf' })
  assert.equal(seen[1]!.url, origin + '/api/functions/list-queue?format=pdf')
})

test('a call the session service answers busy is tried once more after Retry-After, under the same key', async t => {
  const { functions, seen } = invoker(t, [() => sessionAnswer('busy', 503, { retryAfter: '1' }), () => Response.json({ recordId: 'r-2' })])
  const started = Date.now()
  const answer = await functions.invoke('renew', { body: { licenceId: 'l-1' } })
  assert.deepEqual(answer.data, { recordId: 'r-2' })
  assert.equal(seen.length, 2)
  assert.ok(Date.now() - started >= 900)
  const [first, retry] = seen.map(call => call.headers.get('idempotency-key'))
  assert.match(first ?? '', uuid)
  assert.equal(retry, first)
  assert.equal(answer.idempotencyKey, first)
})

test('a call still busy after its one retry fails busy, with nothing sent on and the key to try again', async t => {
  const { functions, seen } = invoker(t, [() => sessionAnswer('busy', 503, { retryAfter: '30' })])
  const started = Date.now()
  const error = await failure(functions.invoke('renew', { body: {} }))
  const waited = Date.now() - started
  assert.deepEqual([error.kind, error.reason, error.status, error.code, error.retryAfterSeconds, error.outcomeUnknown],
    ['unreachable', 'busy', 503, 'session.busy', 30, false])
  assert.equal(seen.length, 2)
  assert.ok(waited >= 1900 && waited < 3000, String(waited))
  assert.equal(error.idempotencyKey, seen[0]!.headers.get('idempotency-key'))
  assert.equal(seen[1]!.headers.get('idempotency-key'), error.idempotencyKey)
  assert.equal(describeError(error), 'The service is busy or unavailable, so try again shortly.')
  // The page tries the same logical call again under the key it was given.
  const { functions: again, seen: next } = invoker(t, [() => Response.json({ recordId: 'r-3' })])
  const answer = await again.invoke('renew', { body: {}, idempotencyKey: error.idempotencyKey })
  assert.equal(next[0]!.headers.get('idempotency-key'), error.idempotencyKey)
  assert.equal(answer.idempotencyKey, error.idempotencyKey)
})

test('a busy answer is not tried again without Retry-After, or when the wait outlasts the time left', async t => {
  const plain = invoker(t, [() => sessionAnswer('busy', 503)])
  assert.equal((await failure(plain.functions.invoke('renew'))).reason, 'busy')
  assert.equal(plain.seen.length, 1)
  const short = invoker(t, [() => sessionAnswer('busy', 503, { retryAfter: '2' })], { timeoutMs: 1500 })
  assert.equal((await failure(short.functions.invoke('renew'))).reason, 'busy')
  assert.equal(short.seen.length, 1)
})

test('an expired sign-in, an unavailable session check and a refusal read as the page client reads them', async t => {
  const expired = await failure(invoker(t, [() => sessionAnswer('expired', 401)]).functions.invoke('renew', { body: {} }))
  assert.deepEqual([expired.kind, expired.reason, expired.status, expired.outcomeUnknown], ['refused', 'sign-in-expired', 401, false])
  assert.equal(describeError(expired), 'Your sign-in has ended, so sign in again.')
  const unavailable = invoker(t, [() => sessionAnswer('unavailable', 503, { retryAfter: '1' })])
  const down = await failure(unavailable.functions.invoke('renew', { body: {} }))
  assert.deepEqual([down.kind, down.reason, down.status, down.outcomeUnknown], ['unreachable', 'status', 503, false])
  assert.equal(unavailable.seen.length, 1)
  const refused = await failure(invoker(t, [() => sessionAnswer('refused', 403)]).functions.invoke('renew', { body: {} }))
  assert.deepEqual([refused.kind, refused.reason, refused.status, refused.code, refused.outcomeUnknown],
    ['refused', 'status', 403, 'session.refused', false])
})

test('only the session service can say a sign-in expired or a call was not sent', async t => {
  // A function's own answers lose the session marker at the gateway, so they read as the function's.
  const forged401 = await failure(invoker(t, [() => sessionAnswer('expired', 401, { marked: false })]).functions.invoke('renew', { body: {} }))
  assert.deepEqual([forged401.kind, forged401.reason], ['refused', 'status'])
  const forgedBusy = invoker(t, [() => sessionAnswer('busy', 503, { marked: false, retryAfter: '1' })])
  const busy = await failure(forgedBusy.functions.invoke('renew', { body: {} }))
  assert.deepEqual([busy.kind, busy.reason, busy.outcomeUnknown], ['unreachable', 'status', true])
  assert.equal(forgedBusy.seen.length, 1)
})

test('only a marked Session admission timeout confirms that a function did not start', async t => {
  for (const marked of [true, false]) {
    const { functions, seen } = invoker(t, [() => sessionAnswer('coordinator-timeout', 504, { marked, retryAfter: '1' })])
    const error = await failure(functions.invoke('renew', { body: {} }))
    assert.deepEqual([error.status, error.code, error.reason, error.outcomeUnknown],
      [504, 'session.coordinator-timeout', marked ? 'timeout' : 'status', !marked])
    assert.equal(seen.length, 1)
  }
})

test("a function's own refusal or failure keeps its problem, and says whether a write may have landed", async t => {
  const problem = { type: 'about:blank', title: 'Not renewable', status: 422, code: 'licence.not-renewable', detail: 'Expired too long ago.' }
  const refused = await failure(invoker(t, [() => Response.json(problem, { status: 422, headers: { 'content-type': 'application/problem+json' } })])
    .functions.invoke('renew', { body: {} }))
  assert.deepEqual([refused.kind, refused.reason, refused.status, refused.code, refused.detail, refused.outcomeUnknown],
    ['refused', 'status', 422, 'licence.not-renewable', 'Expired too long ago.', false])
  const stale = await failure(invoker(t, [() => new Response(null, { status: 412 })]).functions.invoke('renew', { body: {} }))
  assert.deepEqual([stale.kind, stale.reason], ['unexpected', 'stale'])
  const write = await failure(invoker(t, [() => new Response('boom', { status: 500 })]).functions.invoke('renew', { body: {} }))
  assert.deepEqual([write.kind, write.reason, write.status, write.outcomeUnknown], ['unreachable', 'status', 500, true])
  const read = await failure(invoker(t, [() => new Response('boom', { status: 500 })]).functions.invoke('renew', { method: 'GET' }))
  assert.equal(read.outcomeUnknown, false)
  const lost = await failure(invoker(t, [() => { throw new TypeError('network') }]).functions.invoke('renew', { body: {} }))
  assert.deepEqual([lost.kind, lost.reason, lost.outcomeUnknown], ['unreachable', 'network', true])
  assert.match(lost.idempotencyKey ?? '', uuid)
})

test('both function invokers use the verified write outcome before the status heuristic', async t => {
  const mismatched = () => {
    const answer = functionAnswer('failed', 500, false)
    answer.headers.set('registry-call-id', 'b'.repeat(32))
    return answer
  }
  for (const [response, status, unknown] of [
    [() => functionAnswer('product-refused', 422, true), 422, true],
    [() => functionAnswer('product-refused', 422, true, { type: 'https://agency.example/problems/duplicate' }), 422, true],
    [() => functionAnswer('PRODUCT-REFUSED', 422, true), 422, true],
    [() => functionAnswer('failed', 500, false, { type: 'https://agency.example/problems/error' }), 500, true],
    [() => functionAnswer('product-refused', 422, true, { traceId: 'b'.repeat(32) }), 422, false],
    [() => functionAnswer('product-refused', 422, true, { status: 403 }), 422, false],
    [() => functionAnswer('upstream-failed', 502, false), 502, false],
    [mismatched, 500, true],
    [() => new Response(null, { status: 422 }), 422, false],
  ] as const) {
    const { functions, seen } = invoker(t, [response, response, () => new Response(null, { status: 204 })])
    const error = await failure(functions.invoke('renew'))
    assert.deepEqual([error.status, error.outcomeUnknown], [status, unknown])
    const attempt = functions.attempt('renew')
    assert.equal((await attempt()).status, status)
    assert.equal((await attempt()).status, 204)
    assert.equal(seen[1]!.headers.get('idempotency-key') === seen[2]!.headers.get('idempotency-key'), unknown)
  }
})

test('a binding-confirmed custom 5xx releases the attempt key for a changed body', async t => {
  const response = () => {
    const answer = functionAnswer('upstream-failed', 502, false, { type: 'https://agency.example/problems/refused' })
    answer.headers.set('registry-function-outcome', 'other, NoT-WrItTeN')
    return answer
  }
  const { functions, seen } = invoker(t, [response, response, () => new Response(null, { status: 204 })])
  assert.equal((await failure(functions.invoke('renew'))).outcomeUnknown, false)
  const renew = functions.attempt('renew')
  const refused = await renew({ body: { licence: 'original' } })
  assert.deepEqual([refused.ok, refused.status, refused.outcomeUnknown], [false, 502, false])
  assert.equal((await renew({ body: { licence: 'corrected' } })).ok, true)
  assert.notEqual(seen[1]!.headers.get('idempotency-key'), seen[2]!.headers.get('idempotency-key'))
})

test('unknown takes precedence over not-written and retains the attempt key', async t => {
  const response = () => {
    const answer = functionAnswer('product-refused', 422, false)
    answer.headers.append('registry-function-outcome', 'unknown')
    answer.headers.append('registry-function-outcome', 'not-written')
    return answer
  }
  const { functions, seen } = invoker(t, [response, response, () => new Response(null, { status: 204 })])
  assert.equal((await failure(functions.invoke('renew'))).outcomeUnknown, true)
  const renew = functions.attempt('renew')
  const original = { body: { licence: 'original' } }
  assert.equal((await renew(original)).outcomeUnknown, true)
  await assert.rejects(renew({ body: { licence: 'corrected' } }), UnresolvedFunctionAttemptError)
  assert.equal((await renew(original)).ok, true)
  assert.equal(seen[1]!.headers.get('idempotency-key'), seen[2]!.headers.get('idempotency-key'))
})

test('the confirmed outcome survives an unreadable error body', async t => {
  const { functions } = invoker(t, [() => new Response(new ReadableStream({
    pull() { throw new Error('Unreadable error body') },
  }), { status: 502, headers: { 'registry-function-outcome': 'not-written' } })])
  assert.equal((await failure(functions.invoke('renew'))).outcomeUnknown, false)
})

test('a binding-marked 4xx reports uncertainty and keeps the key even without a function problem', async t => {
  const response = () => new Response('Please check your inputs.', {
    status: 422, headers: { 'registry-function-outcome': 'unknown' },
  })
  const { functions, seen } = invoker(t, [response, response, () => new Response(null, { status: 204 })])
  const error = await failure(functions.invoke('renew'))
  assert.equal(error.outcomeUnknown, true)
  const renew = functions.attempt('renew')
  const refused = await renew()
  assert.equal(refused.status, 422)
  assert.equal(refused.outcomeUnknown, true)
  assert.equal((await renew()).outcomeUnknown, false)
  assert.equal(seen[1]!.headers.get('idempotency-key'), seen[2]!.headers.get('idempotency-key'))
})

test('a problem cannot claim a known outcome when the binding marks the answer unknown', async t => {
  for (const outcomeUnknown of [true, false]) {
    const { functions } = invoker(t, [() => {
      const answer = functionAnswer('product-refused', 422, outcomeUnknown)
      answer.headers.set('registry-function-outcome', 'unknown')
      return answer
    }])
    const error = await failure(functions.invoke('renew'))
    assert.equal(error.kind, 'unreachable')
    assert.equal(error.outcomeUnknown, true)
    assert.equal(error.problem?.outcomeUnknown, true)
    assert.equal((await functions.attempt('renew')()).problem?.outcomeUnknown, true)
  }
})

test('either function caller honours a mixed-case unknown outcome among repeated header values', async t => {
  for (const [values, unknown] of [
    [['other, \tUnKnOwN , next'], true],
    [['other', ' UNKNOWN '], true],
    [['unknown-ish', 'known'], false],
  ] as const) {
    const response = () => {
      const headers = new Headers()
      for (const value of values) headers.append('rEgIsTrY-fUnCtIoN-oUtCoMe', value)
      return new Response('Try again.', { status: 422, headers })
    }
    const { functions, seen } = invoker(t, [response, response, () => new Response(null, { status: 204 })])
    assert.equal((await failure(functions.invoke('renew'))).outcomeUnknown, unknown)
    const renew = functions.attempt('renew')
    assert.equal((await renew()).outcomeUnknown, unknown)
    assert.equal((await renew()).ok, true)
    assert.equal(seen[1]!.headers.get('idempotency-key') === seen[2]!.headers.get('idempotency-key'), unknown)
  }
})

test('an uncertain function problem never probes whether the person signed out', async t => {
  for (const marked of [false, true]) {
    const { functions, seen } = invoker(t, [() => {
      const answer = functionAnswer('sign-in-expired', 401, !marked)
      if (marked) answer.headers.set('registry-function-outcome', 'unknown')
      return answer
    }])
    const answer = await functions.attempt('renew')()
    assert.equal(answer.signedOut, undefined)
    assert.equal(seen.length, 1)
    assert.equal(answer.outcomeUnknown, true)
  }
})

test('an original redirect settles the same key before reading its body', async t => {
  for (const hidden of [false, true]) {
    const original = () => {
      if (hidden) return Object.defineProperty(Response.error(), 'type', { value: 'opaqueredirect' })
      return new Response(new ReadableStream({ pull() { throw new Error('Unreadable redirect body') } }), {
        status: 303, headers: { location: '/receipt' },
      })
    }
    const { functions, seen } = invoker(t, [
      () => { throw new TypeError('The answer was lost.') }, original, () => new Response(null, { status: 204 }),
    ])
    const renew = functions.attempt('renew')
    assert.equal((await renew()).ok, false)
    const answer = await renew()
    assert.deepEqual([answer.ok, answer.status, answer.redirect, answer.outcomeUnknown, answer.data],
      [true, hidden ? 0 : 303, true, false, undefined])
    assert.equal((await renew()).ok, true)
    assert.equal(seen[0]!.headers.get('idempotency-key'), seen[1]!.headers.get('idempotency-key'))
    assert.notEqual(seen[1]!.headers.get('idempotency-key'), seen[2]!.headers.get('idempotency-key'))
    assert.ok(seen.every(call => call.redirect === 'manual'))
  }
})

test('a destination response cannot settle the original keyed request', async t => {
  for (const redirected of [false, true]) {
    const { functions, seen } = invoker(t, [() => Object.defineProperties(new Response('Refused at the destination.', {
      status: 502, headers: { 'registry-function-outcome': 'not-written' },
    }), {
      redirected: { value: redirected },
      url: { value: origin + (redirected ? '/api/functions/renew' : '/receipt') },
    }), () => new Response(null, { status: 204 })])
    const renew = functions.attempt('renew')
    const answer = await renew()
    assert.equal(answer.ok, false)
    assert.equal(answer.outcomeUnknown, true)
    assert.equal((await renew()).ok, true)
    assert.equal(seen[0]!.headers.get('idempotency-key'), seen[1]!.headers.get('idempotency-key'))
  }
})

test('a call that outlasts its time or is aborted stops', async t => {
  const hang = () => new Promise<Response>(() => {})
  const late = await failure(invoker(t, [hang], { timeoutMs: 50 }).functions.invoke('renew', { body: {} }))
  assert.deepEqual([late.kind, late.reason, late.outcomeUnknown], ['unreachable', 'timeout', true])
  const controller = new AbortController()
  const { functions, seen } = invoker(t, [hang])
  const request = { method: 'GET', signal: controller.signal }
  const pending = functions.invoke('renew', request)
  controller.abort()
  const aborted = await failure(pending)
  assert.deepEqual([aborted.reason, aborted.outcomeUnknown, seen.length], ['aborted', true, 1])
  const stopped = await failure(functions.invoke('renew', request))
  assert.deepEqual([stopped.reason, stopped.outcomeUnknown, seen.length], ['aborted', false, 1])
})

test('the invoker refuses a call it could not send as a page call', async t => {
  const { functions, seen } = invoker(t, [() => Response.json({})])
  await assert.rejects(functions.invoke('missing' as 'renew'), /Unknown function/u)
  for (const path of ['/../other', '/%2e%2e/other', 'items', '//elsewhere.example/x', '#fragment']) {
    await assert.rejects(functions.invoke('renew', { path }), /below its function/u, path)
  }
  for (const name of ['Authorization', 'cookie', 'Idempotency-Key', 'registry-client', 'Registry-Call-Pass']) {
    await assert.rejects(functions.invoke('renew', { headers: { [name]: 'x' } }), /cannot send/u, name)
  }
  await assert.rejects(functions.invoke('renew', { idempotencyKey: '' }), /idempotency key/u)
  assert.equal(seen.length, 0)
  const page = globalThis as { location?: unknown }
  page.location = undefined
  await assert.rejects(functions.invoke('renew'), /calls from a page/u)
  assert.throws(() => createFunctionInvoker({ renew: 'https://elsewhere.example/api/functions/renew' }), /page's own paths/u)
})

test('an answer and a failure name the call by the id the service gave it, so a page can show a reference', async t => {
  // A call ID is 32 lower-case hex, the call's trace ID.
  const ids = ['0af7651916cd43dd8448eb211c80319c', '4bf92f3577b34da6a3ce929d0e0e4736', 'b7ad6b7169203331b7ad6b7169203331'] as const
  const { functions } = invoker(t, [
    () => Response.json({ recordId: 'r-1' }, { headers: { 'registry-call-id': ids[0] } }),
    () => {
      const answer = sessionAnswer('busy', 503)
      answer.headers.set('registry-call-id', ids[1])
      return answer
    },
    () => new Response(JSON.stringify({ code: 'function.failed', status: 500 }),
      { status: 500, headers: { 'content-type': 'application/problem+json', 'registry-call-id': ids[2] } }),
    () => new Response(null, { status: 204, headers: { 'registry-call-id': ids[0].toUpperCase() } }),
    () => new Response(null, { status: 204 }),
  ])
  assert.equal((await functions.invoke('renew')).callId, ids[0])
  // A busy answer without Retry-After is not tried again.
  assert.equal((await failure(functions.invoke('renew'))).callId, ids[1])
  assert.equal((await failure(functions.invoke('renew'))).callId, ids[2])
  // A value that cannot be a call id, or none, names no call.
  assert.equal((await functions.invoke('renew')).callId, undefined)
  assert.equal((await functions.invoke('renew')).callId, undefined)
})

test("the gateway's own 403 and 503, unmarked and naming no call, are plain failures", async t => {
  // A refused entry check, and the answer when the session service cannot be reached.
  const { functions, seen } = invoker(t, [
    () => new Response('Forbidden', { status: 403, headers: { 'content-type': 'text/plain' } }),
    () => new Response(JSON.stringify({ type: sessionType + 'unavailable', title: 'Session', status: 503, code: 'session.unavailable' }),
      { status: 503, headers: { 'content-type': 'application/problem+json', 'retry-after': '1' } }),
  ])
  const refused = await failure(functions.invoke('renew'))
  assert.deepEqual([refused.kind, refused.reason, refused.status, refused.callId, refused.outcomeUnknown],
    ['unexpected', 'status', 403, undefined, false])
  const unavailable = await failure(functions.invoke('renew'))
  // Only the session service's marked busy answer is tried again, and only its marked answers say nothing was sent.
  assert.deepEqual([unavailable.kind, unavailable.reason, unavailable.status, unavailable.callId, unavailable.outcomeUnknown],
    ['unreachable', 'status', 503, undefined, true])
  assert.equal(seen.length, 2)
})

test('overlapping page invocations keep the key of an in-flight or uncertain call', async t => {
  let finishSlow!: (answer: Response) => void
  let finishThird!: (answer: Response) => void
  const slow = new Promise<Response>(resolve => { finishSlow = resolve })
  const third = new Promise<Response>(resolve => { finishThird = resolve })
  const finished = () => new Response(null, { status: 204 })
  const { functions, seen } = invoker(t, [
    () => functionAnswer('product-refused', 422, false), () => slow, () => third, finished, finished,
  ])
  const attempt = functions.attempt('renew')
  const rejected = attempt()
  const pending = attempt()
  assert.equal((await rejected).status, 422)
  const alsoPending = attempt()
  finishSlow(functionAnswer('failed', 500, true))
  assert.equal((await pending).problem?.outcomeUnknown, true)
  finishThird(finished())
  assert.equal((await alsoPending).status, 204)
  assert.equal((await attempt()).status, 204)
  assert.equal((await attempt()).status, 204)
  const keys = seen.map(call => call.headers.get('idempotency-key'))
  assert.match(keys[0] ?? '', uuid)
  assert.deepEqual(keys.slice(0, 4), Array(4).fill(keys[0]))
  assert.notEqual(keys[4], keys[0])
})

test('an interrupted marked GET keeps its key through a later refusal', async t => {
  const { functions, seen } = invoker(t, [
    () => new Response(new ReadableStream({
      pull(controller) { controller.error(new TypeError('answer connection closed')) },
    }), { status: 422, headers: { 'Registry-Function-Outcome': 'unknown' } }),
    () => sessionAnswer('refused', 403),
    () => new Response(null, { status: 204 }),
  ])
  const renew = functions.attempt('renew')
  const request = { method: 'GET' }
  const interrupted = await renew(request)
  assert.deepEqual([interrupted.status, interrupted.outcomeUnknown, seen.length], [422, true, 1])
  const refused = await renew(request)
  assert.deepEqual([refused.status, refused.outcomeUnknown, seen.length], [403, false, 2])
  assert.equal((await renew(request)).ok, true)
  const keys = seen.map(call => call.headers.get('idempotency-key'))
  assert.match(keys[0] ?? '', uuid)
  assert.deepEqual(keys, Array(3).fill(keys[0]))
})

test('a problem reflects uncertainty from the current send or an interrupted read retry', async t => {
  const custom = () => functionAnswer('failed', 500, false, {
    type: 'https://agency.example/problems/invalid',
    traceId: 'b'.repeat(32),
  })
  const { functions } = invoker(t, [custom])
  const direct = await failure(functions.invoke('renew'))
  assert.deepEqual([direct.outcomeUnknown, direct.problem?.outcomeUnknown], [true, true])
  const attempted = await functions.attempt('renew')()
  assert.deepEqual([attempted.outcomeUnknown, attempted.problem?.outcomeUnknown], [true, true])

  const retry = invoker(t, [
    () => { throw new TypeError('GET answer was lost') },
    () => functionAnswer('product-refused', 422, false),
    () => new Response(null, { status: 204 }),
  ])
  const read = retry.functions.attempt('renew')
  const refused = await read({ method: 'GET' })
  assert.deepEqual([refused.status, refused.outcomeUnknown, refused.problem?.outcomeUnknown], [422, true, true])
  assert.equal((await read({ method: 'GET' })).ok, true)
  assert.equal(new Set(retry.seen.map(call => call.headers.get('idempotency-key'))).size, 1)
})

test('a read whose answer stream fails retries once with the same key', async t => {
  const interrupted = () => new Response(new ReadableStream({
    pull(controller) { controller.error(new TypeError('answer connection closed')) },
  }), { status: 200 })
  const finished = () => new Response(null, { status: 204 })
  for (const [method, second, status, attempts] of [
    ['GET', finished, 204, 2],
    ['HEAD', finished, 204, 2],
    ['GET', () => sessionAnswer('refused', 403), 403, 2],
    ['GET', interrupted, 200, 2],
    ['POST', interrupted, 200, 1],
  ] as const) {
    const { functions, seen } = invoker(t, [interrupted, second, finished])
    const renew = functions.attempt('renew')
    const answer = await renew({ method })
    assert.deepEqual([answer.ok, answer.status, answer.outcomeUnknown, seen.length], [status === 204, status, status !== 204, attempts])
    assert.equal(new Set(seen.map(call => call.headers.get('idempotency-key'))).size, 1)
    if (status === 403) {
      assert.equal((await renew({ method })).ok, true)
      assert.equal(seen[2]!.headers.get('idempotency-key'), seen[0]!.headers.get('idempotency-key'))
    }
  }
  const interruptedAfterBudget = () => new Response(new ReadableStream({ pull() { return new Promise(() => {}) } }), { status: 200 })
  const expired = invoker(t, [interruptedAfterBudget, () => new Response(null, { status: 204 })], { timeoutMs: 25 })
  assert.equal((await expired.functions.attempt('renew')({ method: 'GET' })).ok, false)
  assert.equal(expired.seen.length, 1)
})

test('an incomplete success answer keeps the read key for a successful replay', async t => {
  for (const method of ['GET', 'HEAD']) {
    for (const reason of ['network', 'abort', 'deadline', 'too large', 'schema']) {
      await t.test(method + ' ' + reason, async t => {
        const abort = new AbortController()
        let reading!: () => void
        const started = new Promise<void>(resolve => { reading = resolve })
        const incomplete = () => {
          if (reason === 'schema') return new Response('{', { headers: { 'content-type': 'application/json' } })
          if (reason === 'too large') return new Response('too large')
          return new Response(new ReadableStream({
            pull(controller) {
              reading()
              if (reason === 'network') controller.error(new TypeError('answer connection closed'))
            },
          }, { highWaterMark: 0 }))
        }
        const finished = () => new Response(null, { status: 204 })
        const { functions, seen } = invoker(t, [incomplete, ...(reason === 'network' ? [incomplete] : []), finished], {
          timeoutMs: reason === 'deadline' ? 50 : 1_000,
          maxResponseBytes: reason === 'too large' ? 3 : undefined,
        })
        const renew = functions.attempt('renew')
        const pending = renew({ method, signal: abort.signal })
        if (reason === 'abort') {
          await started
          abort.abort()
        }
        const answer = await pending
        assert.deepEqual([answer.status, answer.outcomeUnknown, seen.length], [200, true, reason === 'network' ? 2 : 1])
        const firstKey = seen[0]!.headers.get('idempotency-key')
        assert.equal((await renew({ method })).ok, true)
        assert.ok(seen.every(call => call.headers.get('idempotency-key') === firstKey))
        assert.equal((await renew({ method })).ok, true)
        assert.notEqual(seen.at(-1)!.headers.get('idempotency-key'), firstKey)
      })
    }
  }
})
