import { strict as assert } from 'node:assert'
import { createServer, IncomingMessage } from 'node:http'
import { once } from 'node:events'
import { test } from 'node:test'

import { callerHeader, publicCallerHeader } from '../call-pass.mjs'
import { startPreviewGateway } from '../gateway.mjs'

const sessionProblemType = 'https://id.registrystack.org/problems/registry-platform/session/'
const runNamespace = '00000000000040008000000000000123'
const otherRunNamespace = '00000000000040008000000000000456'
const sessionCookies = ['registry-session-' + runNamespace, 'registry-signin-' + runNamespace]

async function subject() {
  return await import('../session-gateway.mjs')
}

async function listen(t, handler) {
  const calls = []
  const server = createServer(async (request, response) => {
    const body = []
    for await (const chunk of request) body.push(chunk)
    const call = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(body).toString() }
    calls.push(call)
    await handler(request, response, call)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => server.close(resolve)))
  return { origin: 'http://127.0.0.1:' + server.address().port, calls }
}

async function gateway(t, handler, options = {}) {
  const peer = await listen(t, handler)
  const { createSessionGateway } = await subject()
  return {
    peer,
    session: createSessionGateway({
      checkOrigin: peer.origin,
      passCheckOrigin: peer.origin,
      reviewCheckOrigin: peer.origin,
      publicOrigin: peer.origin,
      sessionCookieNames: sessionCookies,
      timeoutMilliseconds: 200,
      ...options,
    }),
  }
}

test('the review check preserves the source target and sends only the Casework bearer', async t => {
  const { session, peer } = await gateway(t, (_request, response) => {
    response.writeHead(200, {
      authorization: 'Bearer checked-breg-source',
      'x-envoy-auth-headers-to-remove': 'cookie',
      'registry-call-id': 'not-for-review',
    }).end()
  })
  const target = '/source/v1/proposals/p-1/review-context?accessProfile=reviewer&include=answers'
  const decision = await session.reviewCheck(request(target, {
    method: 'HEAD',
    headers: {
      authorization: 'Bearer checked-casework',
      cookie: 'application=forged',
      origin: 'http://attacker.invalid',
      'registry-source-authorization': 'Bearer forged-source',
      'registry-source-profile': 'administrator',
      'registry-call-pass': 'forged-pass',
      'x-private': 'forged-private',
    },
  }))

  assert.deepEqual(peer.calls.map(call => [call.method, call.url]), [
    ['HEAD', '/review' + target],
  ])
  assert.deepEqual(Object.fromEntries(Object.entries(peer.calls[0].headers)
    .filter(([name]) => !['connection', 'host'].includes(name))), {
    authorization: 'Bearer checked-casework',
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.headers.get('authorization'), 'Bearer checked-breg-source')
  assert.equal(decision.headers.get('cookie'), null)
  assert.equal(decision.headers.get('registry-source-authorization'), null)
  assert.equal(decision.headers.get('registry-source-profile'), null)
  assert.equal(decision.headers.get('registry-call-id'), null)
  assert.equal(decision.headers.get('registry-call-pass'), null)
  assert.equal(decision.headers.get('x-private'), null)
})

test('the review check fails closed when its listener or success answer is unusable', async t => {
  const { session } = await gateway(t, (_request, response) => {
    response.writeHead(200, { authorization: 'Bearer source-without-removal-contract' }).end()
  })
  const malformed = await session.reviewCheck(request('/source/v1/registry?accessProfile=reviewer', {
    headers: { authorization: 'Bearer checked-casework' },
  }))
  assert.equal(malformed.kind, 'answer')
  assert.equal(malformed.response.status, 503)

  const { createSessionGateway } = await subject()
  assert.throws(() => createSessionGateway({
    checkOrigin: 'http://127.0.0.1:41001',
    reviewCheckOrigin: 'http://127.0.0.2:41002',
    publicOrigin: 'http://127.0.0.1:41003',
  }), /reviewCheckOrigin must be an exact IPv4 loopback HTTP origin/u)
})

function request(target, { method = 'GET', headers = {}, body } = {}) {
  return { method, target, headers: new Headers(headers), body }
}

test('the check preserves the raw method and target and sends only Session check headers', async t => {
  const { session, peer } = await gateway(t, (_request, response) => {
    response.writeHead(200, {
      authorization: 'Bearer from-session',
      'registry-call-id': '1'.repeat(32),
      'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-source-authorization',
      'x-private': 'not-for-the-upstream',
    }).end()
  })
  const target = '/registry/permits/v1/records?literal=%2F&word=a%20b'
  const decision = await session.check(request(target, {
    method: 'PATCH',
    headers: {
      accept: 'application/json',
      authorization: 'Bearer browser-forgery',
      cookie: 'registry-session-' + runNamespace + '=opaque; application=kept',
      origin: 'http://127.0.0.1:41000',
      'registry-call-id': 'browser-forgery',
      'registry-call-timeout': '1000',
      'registry-client': 'page',
      'registry-source-authorization': 'Bearer source-forgery',
      'registry-source-profile': 'reviewer',
      'sec-fetch-site': 'same-origin',
      'x-private': 'browser-private',
    },
  }))

  assert.equal(peer.calls.length, 1)
  assert.equal(peer.calls[0].method, 'PATCH')
  assert.equal(peer.calls[0].url, '/check' + target)
  assert.equal(peer.calls[0].body, '')
  assert.deepEqual(Object.fromEntries(Object.entries(peer.calls[0].headers)
    .filter(([name]) => !['connection', 'content-length', 'host'].includes(name))), {
    cookie: 'registry-session-' + runNamespace + '=opaque; application=kept',
    origin: 'http://127.0.0.1:41000',
    'registry-client': 'page',
    'registry-source-profile': 'reviewer',
    'sec-fetch-site': 'same-origin',
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.headers.get('accept'), 'application/json')
  assert.equal(decision.headers.get('authorization'), 'Bearer from-session')
  assert.equal(decision.headers.get('cookie'), null)
  assert.equal(decision.headers.get('registry-call-id'), '1'.repeat(32))
  assert.equal(decision.headers.get('registry-call-timeout'), null)
  assert.equal(decision.headers.get('registry-source-authorization'), null)
  assert.equal(decision.headers.get('x-envoy-auth-headers-to-remove'), null)
  assert.equal(decision.headers.get('x-private'), 'browser-private')
})

test('the check returns redirects and marked 401 answers without following or rewriting them', async t => {
  const answers = {
    '/check/page': [302, {
      location: '/session/sign-in?return=%2Fpage',
      'cache-control': 'no-store',
      'registry-session-answer': '1',
    }, ''],
    '/check/registry': [401, {
      'content-type': 'application/problem+json',
      'registry-call-id': '9'.repeat(32),
      'registry-session-answer': '1',
    }, JSON.stringify({
      type: sessionProblemType + 'expired', title: 'Sign-in expired', status: 401, code: 'session.expired',
    })],
  }
  const { session, peer } = await gateway(t, (incoming, response) => {
    const [status, headers, body] = answers[incoming.url]
    response.writeHead(status, headers).end(body)
  })

  const redirect = await session.check(request('/page'))
  assert.equal(redirect.kind, 'answer')
  assert.equal(redirect.response.status, 302)
  assert.equal(redirect.response.headers.get('location'), '/session/sign-in?return=%2Fpage')
  assert.equal(redirect.response.headers.get('registry-session-answer'), '1')
  assert.equal(await redirect.response.text(), '')

  const expired = await session.check(request('/registry'))
  assert.equal(expired.kind, 'answer')
  assert.equal(expired.response.status, 401)
  assert.equal(expired.response.headers.get('registry-call-id'), '9'.repeat(32))
  assert.equal(expired.response.headers.get('registry-session-answer'), '1')
  assert.deepEqual(await expired.response.json(), {
    type: sessionProblemType + 'expired', title: 'Sign-in expired', status: 401, code: 'session.expired',
  })
  assert.deepEqual(peer.calls.map(call => call.url), ['/check/page', '/check/registry'])
})

test('a malformed check success recovers only a formatted pass from the pinned Session answer', async t => {
  const passes = [
    'rsp1_abcdefgh_' + 'A'.repeat(43),
    'rsp1_abcdefgh_' + 'B'.repeat(43),
    undefined,
  ]
  const removals = [undefined, ',', undefined]
  const { session, peer } = await gateway(t, (_request, response) => {
    const pass = passes.shift()
    const removal = removals.shift()
    response.writeHead(200, {
      ...(pass === undefined ? {} : { 'registry-call-pass': pass }),
      ...(removal === undefined ? {} : { 'x-envoy-auth-headers-to-remove': removal }),
    }).end()
  })

  for (const expected of [
    'rsp1_abcdefgh_' + 'A'.repeat(43),
    'rsp1_abcdefgh_' + 'B'.repeat(43),
    undefined,
  ]) {
    const decision = await session.check(request('/api/functions/who', {
      headers: { 'registry-call-pass': 'rsp1_abcdefgh_' + 'C'.repeat(43) },
    }))
    assert.equal(decision.kind, 'answer')
    assert.equal(decision.response.status, 503)
    assert.equal(decision.pass, expected)
  }
  assert.ok(peer.calls.every(call => call.headers['registry-call-pass'] === undefined))
})

test('the check restores carried Session 503 and 504 answers and fails closed when Session cannot answer', async t => {
  const carried = [
    [503, 'unavailable', 'Session service unavailable'],
    [504, 'timeout', 'Function timed out'],
  ]
  const { session } = await gateway(t, (_request, response) => {
    const [status, kind, title] = carried.shift()
    response.writeHead(424, {
      'content-type': 'application/problem+json',
      'registry-session-answer': '1',
      'registry-session-status': String(status),
    }).end(JSON.stringify({ type: sessionProblemType + kind, title, status, code: 'session.' + kind }))
  })
  for (const [status, kind, title] of [
    [503, 'unavailable', 'Session service unavailable'],
    [504, 'timeout', 'Function timed out'],
  ]) {
    const answer = await session.check(request('/registry/' + status))
    assert.equal(answer.kind, 'answer')
    assert.equal(answer.response.status, status)
    assert.equal(answer.response.headers.get('registry-session-status'), null)
    assert.deepEqual(await answer.response.json(), {
      type: sessionProblemType + kind, title, status, code: 'session.' + kind,
    })
  }

  const closed = createServer()
  closed.listen(0, '127.0.0.1')
  await once(closed, 'listening')
  const unavailable = 'http://127.0.0.1:' + closed.address().port
  await new Promise(resolve => closed.close(resolve))
  const { createSessionGateway } = await subject()
  const broken = createSessionGateway({
    checkOrigin: unavailable,
    passCheckOrigin: unavailable,
    publicOrigin: unavailable,
    sessionCookieNames: sessionCookies,
    timeoutMilliseconds: 25,
  })
  const failed = await broken.check(request('/registry'))
  assert.equal(failed.kind, 'answer')
  assert.equal(failed.response.status, 503)
  assert.equal(failed.response.headers.get('registry-session-answer'), '1')
  assert.deepEqual(await failed.response.json(), {
    type: sessionProblemType + 'unavailable', title: 'Session service unavailable', status: 503, code: 'session.unavailable',
  })
})

test('a page deadline bounds Session admission below its request cap', { timeout: 2000 }, async t => {
  const { session, peer } = await gateway(t, () => {
    // Session never answers, so only the caller's deadline ends the wait.
  }, { timeoutMilliseconds: 3000 })
  const pageCall = request('/api/functions/who', { headers: { cookie: 'registry-session-' + runNamespace + '=opaque' } })

  let started = performance.now()
  assert.deepEqual(await session.check(pageCall, { deadline: performance.now() + 100 }), { kind: 'expired' })
  assert(performance.now() - started < 1000)
  started = performance.now()
  assert.deepEqual(await session.actor(pageCall, new Set(['applicant']), { deadline: performance.now() + 100 }),
    { kind: 'expired' })
  assert(performance.now() - started < 1000)
  const contacted = peer.calls.length
  assert.deepEqual(await session.check(pageCall, { deadline: performance.now() - 1 }), { kind: 'expired' })
  assert.deepEqual(await session.actor(pageCall, new Set(['applicant']), { deadline: performance.now() - 1 }),
    { kind: 'expired' })
  assert.equal(peer.calls.length, contacted)
})

test('an authored actor lookup keeps its deadline through the private module check', { timeout: 2000 }, async t => {
  const { session, peer } = await gateway(t, async (request, response) => {
    if (request.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ signIn: 'external', claims: {} }))
      return
    }
    await new Promise(resolve => setTimeout(resolve, 250))
    const payload = Buffer.from(JSON.stringify({ rstack_dev_actor: 'applicant' })).toString('base64url')
    response.writeHead(200, {
      authorization: 'Bearer e30.' + payload + '.signature',
      'x-envoy-auth-headers-to-remove': 'cookie',
    }).end()
  }, { timeoutMilliseconds: 1000 })
  const selected = await session.actor(request('/api/functions/who', {
    headers: { cookie: 'registry-session-' + runNamespace + '=opaque' },
  }), new Set(['applicant']), [{ product: 'permits', prefix: '/service/records/', signIns: ['external'] }], {
    deadline: performance.now() + 100,
  })

  assert.deepEqual(selected, { kind: 'expired' })
  assert.deepEqual(peer.calls.map(call => call.url), ['/session/me', '/check/service/records/'])
})

test('after slow Session admission the page deadline stops swaps but allows release', { timeout: 2000 }, async t => {
  const pass = 'rsp1_abcdefgh_' + 'D'.repeat(43)
  const { session, peer } = await gateway(t, async (request, response) => {
    if (request.url.startsWith('/check/')) {
      await new Promise(resolve => setTimeout(resolve, 50))
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'cookie',
        'registry-call-pass': pass,
        'registry-call-id': '1'.repeat(32),
        'registry-call-timeout': '9000',
        traceparent: '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01',
      }).end()
      return
    }
    if (request.method === 'DELETE' && request.url === '/pass/registry-call-pass') {
      response.writeHead(204).end()
      return
    }
    response.writeHead(200, { 'x-envoy-auth-headers-to-remove': 'authorization', authorization: 'Bearer product' }).end()
  }, { timeoutMilliseconds: 3000 })
  const deadline = performance.now() + 300
  const admitted = await session.check(request('/api/functions/who'), { deadline })
  assert.equal(admitted.kind, 'allow')
  assert.equal(admitted.headers.get('registry-call-pass'), pass)

  const headers = { authorization: 'Bearer ' + pass, 'registry-function-answer-ended': 'idle' }
  const product = () => session.passCheck(request('/products/render/v1', { headers }))
  const swap = await product()
  assert.equal(swap.kind, 'allow')
  assert(Number(swap.headers.get('registry-call-timeout')) <= 250, swap.headers.get('registry-call-timeout'))
  await new Promise(resolve => setTimeout(resolve, Math.ceil(deadline - performance.now()) + 5))
  const late = await product()
  assert.equal(late.kind, 'answer')
  assert.equal(late.response.status, 503)

  const release = await session.passCheck(request('/registry-call-pass', { method: 'DELETE', headers }))
  assert.equal(release.kind, 'answer')
  assert.equal(release.response.status, 204)
  assert.deepEqual(peer.calls.map(call => call.headers['registry-function-answer-ended']),
    [undefined, undefined, undefined, 'idle'])
})

async function streamAdmission(t, stream, { publicCall = false, checked = 1000 } = {}) {
  const clock = { now: 0 }
  t.mock.method(performance, 'now', () => clock.now)
  const pass = 'rsp1_abcdefgh_' + 'E'.repeat(43)
  const caller = publicCall ? publicCallerHeader : callerHeader({
    kind: 'person', via: 'page', person: { subject: 'applicant', issuer: 'https://issuer.example', signInKind: 'preview', claims: {} },
  })
  const { session, peer } = await gateway(t, (incoming, response) => {
    if (incoming.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ claims: { rstack_dev_actor: 'applicant' } }))
      return
    }
    if (incoming.url === '/check/api/functions/feed') {
      clock.now += 100
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'cookie',
        'registry-call-pass': pass,
        'registry-call-id': '1'.repeat(32),
        'registry-call-timeout': String(checked),
        'registry-call-caller': caller,
        traceparent: '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01',
      }).end()
      return
    }
    if (incoming.method === 'DELETE' && incoming.url === '/pass/registry-call-pass') {
      response.writeHead(204).end()
      return
    }
    if (clock.now >= (stream.productCalls ? stream.maximumSeconds : 1) * 1000) {
      response.writeHead(403, { 'content-type': 'application/problem+json', 'registry-session-answer': '1' })
        .end(JSON.stringify({ status: 403, code: 'session.call-ended' }))
      return
    }
    // The check can finish after the pass expires, even when Session allowed it.
    clock.now += 25
    response.writeHead(200, { 'x-envoy-auth-headers-to-remove': 'authorization', authorization: 'Bearer product' }).end()
  })
  const host = await listen(t, (_request, response) => response.writeHead(204).end())
  const preview = await startPreviewGateway({
    port: 0, application: host.origin, devUiUrl: new URL(host.origin), session,
    sessionProducts: { permits: { origin: host.origin, kind: 'breg' } },
    preview: { page: '/', functions: ['feed'], publicFunctions: publicCall ? ['feed'] : [], actors: { applicant: {} } },
    functionTimeouts: { feed: 1000 }, functionLimits: { feed: { timeoutSeconds: 1, stream } },
  })
  t.after(() => preview.close())
  const iterator = IncomingMessage.prototype.iterator
  t.mock.method(IncomingMessage.prototype, 'iterator', function (options) {
    clock.now += 200
    return iterator.call(this, options)
  }, { times: 1 })
  const answer = await fetch(preview.origin + '/api/functions/feed', {
    method: 'POST', headers: { origin: preview.origin, 'registry-client': 'page' }, body: '{}',
  })
  const headers = { authorization: 'Bearer ' + pass, 'registry-function-authority': publicCall ? 'service' : 'caller' }
  const swap = () => session.passCheck(request('/products/permits/v1/records', { headers }))
  const release = () => session.passCheck(request('/registry-call-pass', {
    method: 'DELETE', headers: { authorization: 'Bearer ' + pass, 'registry-function-answer-ended': 'completed' },
  }))
  return { answer, host, clock, peer, swap, release }
}

for (const [name, stream, publicCall, deadline] of [
  ['dev_session_gateway_accepts_a_900_second_pass', { maximumSeconds: 900, productCalls: true }, false, 900_000],
  ['a public stream pass stops at 60 seconds', { maximumSeconds: 60, productCalls: true }, true, 60_000],
  ['a page stream with productCalls false keeps a short pass', { maximumSeconds: 900, productCalls: false }, false, 1000],
  ['a page stream without productCalls keeps a short pass', { maximumSeconds: 900 }, false, 1000],
]) {
  test(name, async t => {
    const { answer, host, clock, peer, swap, release } = await streamAdmission(t, { idleSeconds: 30, ...stream }, { publicCall })
    assert.equal(answer.status, 204)
    // The admission check and upload spend 300 ms of the first second.
    assert.equal(host.calls[0].headers['registry-call-timeout'], '700')
    const first = await swap()
    clock.now = deadline - 26 // The check spends 25 ms, leaving one.
    const last = await swap()
    const crossing = await swap()
    const ended = await swap()
    const released = await release()
    assert.equal(released.response.status, 204)
    const product = '/pass/products/permits/v1/records'
    assert.deepEqual(peer.calls.filter(call => call.url.startsWith('/pass/')).map(call => call.url), [
      product, product, product, product, '/pass/registry-call-pass',
    ])
    assert.equal(crossing.kind, 'answer')
    assert.equal(crossing.response.status, 503)
    assert.equal((await crossing.response.json()).code, 'session.unavailable')
    assert.equal(ended.kind, 'answer')
    assert.equal(ended.response.status, 403)
    assert.equal((await ended.response.json()).code, 'session.call-ended')
    assert.deepEqual([first, last].map(result => result.headers?.get('registry-call-timeout')), [
      String(deadline - 325), '1',
    ])
  })
}

test('a shorter checked first-byte budget reduces the long pass and release ends it immediately', async t => {
  const stream = { idleSeconds: 30, maximumSeconds: 900, productCalls: true }
  const { answer, host, clock, swap, release } = await streamAdmission(t, stream, { checked: 600 })
  assert.equal(answer.status, 204)
  assert.equal(host.calls[0].headers['registry-call-timeout'], '400')
  clock.now = 2000
  const before = await swap()
  assert.equal((await release()).response.status, 204)
  const after = await swap()
  assert.equal(after.kind, 'answer')
  assert.equal(after.response.status, 503)
  assert.equal((await after.response.json()).code, 'session.unavailable')
  assert.equal(before.kind, 'allow')
  assert.equal(before.headers.get('registry-call-timeout'), '897675')
})

test('a long pass never permits a page admission header above 60 seconds', async t => {
  const stream = { idleSeconds: 30, maximumSeconds: 900, productCalls: true }
  const { answer, host } = await streamAdmission(t, stream, { checked: 60_001 })
  assert.equal(answer.status, 503)
  assert.equal((await answer.json()).code, 'session.unavailable')
  assert.equal(host.calls.length, 0)
})

test('a checked pass can be released only through the pinned private pass door', async t => {
  const pass = 'rsp1_abcdefgh_' + 'A'.repeat(43)
  const { session, peer } = await gateway(t, (_request, response) => response.writeHead(204).end())

  assert.equal(await session.release(pass, 413), true)
  assert.equal(await session.release('not-a-pass', 503), false)
  assert.deepEqual(peer.calls.map(call => ({ method: call.method, url: call.url, headers: {
    authorization: call.headers.authorization,
    status: call.headers['registry-function-status'],
    answerEnded: call.headers['registry-function-answer-ended'],
  } })), [{
    method: 'DELETE', url: '/pass/registry-call-pass', headers: {
      authorization: 'Bearer ' + pass, status: '413', answerEnded: undefined,
    },
  }])
})

test('the private pass door preserves the product refusal marker on release', async t => {
  const pass = 'rsp1_abcdefgh_' + 'A'.repeat(43)
  const { session, peer } = await gateway(t, (_request, response) => response.writeHead(204).end())
  const headers = { authorization: 'Bearer ' + pass, 'registry-function-product-refused': 'true' }
  await session.passCheck(request('/products/public/v1/availability', { method: 'GET', headers }))
  await session.passCheck(request('/registry-call-pass', { method: 'DELETE', headers }))
  assert.deepEqual(peer.calls.map(call => call.headers['registry-function-product-refused']), [undefined, 'true'])
})

test('the pass check forwards the exact product target and only the pass-door headers', async t => {
  const pass = 'rsp1_abcdefgh_' + 'A'.repeat(43)
  const traceparent = '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01'
  const swapTraceparent = '00-' + '1'.repeat(32) + '-' + '4'.repeat(16) + '-01'
  const { session, peer } = await gateway(t, (request, response) => {
    if (request.url.startsWith('/check/')) {
      response.writeHead(200, {
        'registry-call-pass': pass,
        'registry-call-id': '1'.repeat(32),
        'registry-call-timeout': '1000',
        'registry-call-caller': 'eyJraW5kIjoicGVyc29uIn0',
        traceparent,
        'x-envoy-auth-headers-to-remove': 'cookie,authorization',
      }).end()
      return
    }
    response.writeHead(200, {
      authorization: 'Bearer product-token',
      traceparent: swapTraceparent,
      'x-envoy-auth-headers-to-remove': 'cookie,registry-function-authority,registry-declaration-digest,registry-bundle-digest',
    }).end()
  })
  assert.equal((await session.check(request('/api/functions/render'))).kind, 'allow')
  const target = '/products/permits/v1/records/abc?accessProfile=reader'
  const decision = await session.passCheck(request(target, {
    method: 'POST',
    headers: {
      authorization: 'Bearer ' + pass,
      'content-type': 'application/json',
      cookie: 'forbidden=1',
      'registry-bundle-digest': 'b'.repeat(64),
      'registry-declaration-digest': 'd'.repeat(64),
      'registry-function-authority': 'caller',
      'registry-source-profile': 'forbidden',
      'x-private': 'not-for-the-door',
    },
  }))

  assert.equal(peer.calls.length, 2)
  assert.equal(peer.calls[1].method, 'POST')
  assert.equal(peer.calls[1].url, '/pass' + target)
  assert.deepEqual(Object.fromEntries(Object.entries(peer.calls[1].headers)
    .filter(([name]) => !['connection', 'content-length', 'host'].includes(name))), {
    authorization: 'Bearer ' + pass,
    cookie: 'forbidden=1',
    'registry-bundle-digest': 'b'.repeat(64),
    'registry-declaration-digest': 'd'.repeat(64),
    'registry-function-authority': 'caller',
    'registry-source-profile': 'forbidden',
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.headers.get('authorization'), 'Bearer product-token')
  assert.equal(decision.headers.get('content-type'), 'application/json')
  assert.equal(decision.headers.get('cookie'), null)
  assert.equal(decision.headers.get('registry-function-authority'), null)
  assert.equal(decision.headers.get('registry-declaration-digest'), null)
  assert.equal(decision.headers.get('registry-bundle-digest'), null)
  assert.equal(decision.headers.get('registry-source-profile'), 'forbidden')
  assert.equal(decision.headers.get('traceparent'), swapTraceparent)
  assert.equal(decision.headers.get('registry-call-id'), '1'.repeat(32))
  assert(Number(decision.headers.get('registry-call-timeout')) >= 1)
  assert(Number(decision.headers.get('registry-call-timeout')) <= 1000)
})

test('public Session forwarding preserves each Set-Cookie and does not expose the internal origin', async t => {
  const cookies = [
    'registry-session-' + runNamespace + '=opaque; Path=/; HttpOnly; SameSite=Lax',
    'registry-signin-' + runNamespace + '=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax',
    'application=ordinary; Path=/; HttpOnly',
  ]
  const { session, peer } = await gateway(t, (_request, response) => {
    response.writeHead(303, {
      location: '/signed-in',
      'set-cookie': cookies,
      'x-content-type-options': 'nosniff',
    }).end()
  })
  const answer = await session.public(request('/session/callback?code=one%2Ftwo&state=three', {
    headers: { cookie: 'registry-signin-' + runNamespace + '=pending' },
  }))

  assert.equal(answer.status, 303)
  assert.equal(answer.headers.get('location'), '/signed-in')
  assert.deepEqual(answer.headers.getSetCookie(), cookies)
  assert.equal(answer.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(answer.headers.get('x-session-upstream'), null)
  assert.deepEqual(peer.calls.map(call => [call.method, call.url, call.headers.cookie]), [
    ['GET', '/session/callback?code=one%2Ftwo&state=three', 'registry-signin-' + runNamespace + '=pending'],
  ])
})

test('the actor gate accepts only the signed Session claim and forwards only the current cookie', async t => {
  const { session, peer } = await gateway(t, (_request, response) => {
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      signIn: 'preview', claims: { rstack_dev_actor: 'applicant', name: 'Permit applicant' },
    }))
  })
  const selected = await session.actor(request('/registry/permits/v1/records?rstack_dev_actor=officer', {
    headers: {
      authorization: 'Bearer forged',
      cookie: 'registry-session-' + runNamespace + '=opaque; application=ordinary',
      'rstack-dev-actor': 'officer',
      'registry-client': 'page',
    },
  }), new Set(['applicant', 'officer']))

  assert.deepEqual(selected, { kind: 'actor', actor: 'applicant' })
  assert.equal(peer.calls.length, 1)
  assert.equal(peer.calls[0].method, 'GET')
  assert.equal(peer.calls[0].url, '/session/me')
  assert.deepEqual(Object.fromEntries(Object.entries(peer.calls[0].headers)
    .filter(([name]) => !['connection', 'host'].includes(name))), {
    cookie: 'registry-session-' + runNamespace + '=opaque; application=ordinary',
  })
})

test('an authored service-only actor comes from the exact checked sign-in subject without a product module', async t => {
  let subject = 'applicant-subject'
  const { session, peer } = await gateway(t, (_request, response) => {
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      signIn: 'external', claims: { sub: subject },
    }))
  }, {
    callerActors: [['external', 'https://issuer.example', 'applicant-subject', 'applicant']],
  })
  const call = () => session.actor(request('/api/functions/who', {
    headers: { cookie: 'registry-session-' + runNamespace + '=opaque' },
  }), new Set(['applicant']), [])

  assert.deepEqual(await call(), { kind: 'actor', actor: 'applicant' })
  subject = 'another-subject'
  const refused = await call()
  assert.equal(refused.kind, 'answer')
  assert.equal(refused.response.status, 403)
  assert.deepEqual(peer.calls.map(entry => entry.url), ['/session/me', '/session/me'])
})

test('actor profiles come only from checked configuration and a trusted Session access token', async t => {
  const actorProfiles = { applicant: null, officer: 'permit-officer' }
  const payload = Buffer.from(JSON.stringify({ sub: 'fixture', rstack_dev_actor: 'applicant' })).toString('base64url')
  const { session } = await gateway(t, (_request, response) => {
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      claims: { rstack_dev_actor: 'applicant' },
    }))
  }, { actorProfiles, products: {
    casework: { origin: 'http://127.0.0.1:12345', actorProfiles: { applicant: null, officer: 'permit-officer' } },
  } })
  const selected = await session.actor(request('/registry', {
    headers: { cookie: 'registry-session-' + runNamespace + '=opaque' },
  }), new Set(['applicant', 'officer']))

  assert.deepEqual(selected, { kind: 'actor', actor: 'applicant', profile: null })
  assert.deepEqual(session.accessActor(new Headers({ authorization: 'Bearer e30.' + payload + '.signature' })),
    { actor: 'applicant', profile: null })
  assert.deepEqual(session.accessActor(new Headers({ authorization: 'Bearer e30.' + payload + '.signature' }), 'casework'),
    { actor: 'applicant', profile: null })
  assert.equal(session.accessActor(new Headers({ authorization: 'Bearer e30.'
    + Buffer.from(JSON.stringify({ rstack_dev_actor: 'undeclared' })).toString('base64url') + '.signature' })), undefined)
  assert.equal(session.accessActor(new Headers({ authorization: 'Bearer browser-supplied' })), undefined)
})

test('a run without functions can omit the pass check listener and its pass door fails closed', async t => {
  const peer = await listen(t, (_request, response) => response.writeHead(200, {
    'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-source-authorization',
  }).end())
  const { createSessionGateway } = await subject()
  const session = createSessionGateway({
    checkOrigin: peer.origin,
    publicOrigin: peer.origin,
    timeoutMilliseconds: 200,
  })
  assert.equal((await session.check(request('/'))).kind, 'allow')
  const refused = await session.passCheck(request('/products/permits/v1/records', {
    headers: { authorization: 'Bearer rsp1_abcdefgh_' + 'A'.repeat(43) },
  }))
  assert.equal(refused.kind, 'answer')
  assert.equal(refused.response.status, 503)
  assert.equal((await refused.response.json()).code, 'session.unavailable')
})

test('the actor gate marks an authenticated but undeclared signed alias as refused', async t => {
  const { session } = await gateway(t, (_request, response) => {
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      signIn: 'preview', claims: { rstack_dev_actor: 'undeclared-fixture-person' },
    }))
  })
  const refused = await session.actor(request('/registry/permits/v1/records', {
    headers: { cookie: 'registry-session-' + runNamespace + '=opaque' },
  }), new Set(['applicant', 'officer']))

  assert.equal(refused.kind, 'answer')
  assert.equal(refused.response.status, 403)
  assert.equal(refused.response.headers.get('registry-session-answer'), '1')
  const body = await refused.response.json()
  assert.deepEqual(body, {
    type: sessionProblemType + 'refused', title: 'Forbidden', status: 403, code: 'session.refused',
  })
  assert.doesNotMatch(JSON.stringify(body), /undeclared-fixture-person/u)
})

test('cookie filtering removes every run namespace and the fixed legacy names without catching harmless cookies', async t => {
  const { session } = await gateway(t, (_request, response) => response.writeHead(204).end())
  const requestHeaders = session.stripRequestSessionCookies(new Headers({
    cookie: [
      'registry-session-' + runNamespace + '=ours',
      'registry-signin-' + runNamespace + '=pending',
      '__host-registry-session-' + runNamespace + '=ours-prefixed',
      '__host-registry-signin-' + runNamespace + '=pending-prefixed',
      'registry-session-' + otherRunNamespace + '=theirs',
      'registry-signin-' + otherRunNamespace + '=theirs',
      '__host-registry-session-' + otherRunNamespace + '=theirs-prefixed',
      '__host-registry-signin-' + otherRunNamespace + '=theirs-prefixed',
      'rstack_dev_session_' + runNamespace + '=issuer-ours',
      'rstack_dev_session_' + otherRunNamespace + '=issuer-theirs',
      '__secure-rstack_dev_session_' + runNamespace + '=issuer-ours-prefixed',
      '__secure-rstack_dev_session_' + otherRunNamespace + '=issuer-theirs-prefixed',
      '__Host-registry-session=legacy-host-session',
      'registry-session=legacy-session',
      '__Host-registry-signin=legacy-host-signin',
      'registry-signin=legacy-signin',
      'registry-session-preference=harmless',
      'registry-signin-return=harmless',
      'rstack_dev_session_preference=harmless',
      'application=ordinary',
    ].join('; '),
  }))
  assert.equal(requestHeaders.get('cookie'), [
    'registry-session-preference=harmless',
    'registry-signin-return=harmless',
    'rstack_dev_session_preference=harmless',
    'application=ordinary',
  ].join('; '))

  const responseHeaders = new Headers()
  responseHeaders.append('set-cookie', 'registry-session-' + runNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', 'registry-signin-' + runNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', '__host-registry-session-' + runNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', '__host-registry-signin-' + runNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', 'registry-session-' + otherRunNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', 'registry-signin-' + otherRunNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', '__host-registry-session-' + otherRunNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', '__host-registry-signin-' + otherRunNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', 'rstack_dev_session_' + runNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', 'rstack_dev_session_' + otherRunNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', '__secure-rstack_dev_session_' + runNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', '__secure-rstack_dev_session_' + otherRunNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', '__Host-registry-session=forged; Path=/')
  responseHeaders.append('set-cookie', 'registry-session=forged; Path=/')
  responseHeaders.append('set-cookie', '__Host-registry-signin=forged; Path=/')
  responseHeaders.append('set-cookie', 'registry-signin=forged; Path=/')
  responseHeaders.append('set-cookie', 'registry-session-preference=harmless; Path=/')
  responseHeaders.append('set-cookie', 'registry-signin-return=harmless; Path=/')
  responseHeaders.append('set-cookie', 'rstack_dev_session_preference=harmless; Path=/')
  responseHeaders.append('set-cookie', 'application=ordinary; Path=/')
  const filtered = session.stripResponseSessionCookies(responseHeaders)
  assert.deepEqual(filtered.getSetCookie(), [
    'registry-session-preference=harmless; Path=/',
    'registry-signin-return=harmless; Path=/',
    'rstack_dev_session_preference=harmless; Path=/',
    'application=ordinary; Path=/',
  ])
})

test('checkAs checks a representative page prefix while keeping the method and Session check headers', async t => {
  const { session, peer } = await gateway(t, (incoming, response) => {
    if (incoming.url === '/check/review/') {
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-source-authorization',
      }).end()
      return
    }
    response.writeHead(302, {
      location: '/session/sign-in?return=' + encodeURIComponent(incoming.url.slice('/check'.length)),
      'registry-session-answer': '1',
      'cache-control': 'no-store',
    }).end()
  })
  const probe = request('/@vite/client', {
    method: 'HEAD',
    headers: {
      cookie: 'registry-session-' + runNamespace + '=reviewer',
      'x-private': 'ignored',
    },
  })
  const denied = await session.checkAs('/', probe)
  assert.equal(denied.kind, 'answer')
  assert.equal(denied.response.status, 302)
  assert.equal(denied.response.headers.get('location'), '/session/sign-in?return=%2F')

  const allowed = await session.checkAs('/review/', probe)
  assert.equal(allowed.kind, 'allow')
  assert.deepEqual(peer.calls.map(call => [call.method, call.url]), [
    ['HEAD', '/check/'],
    ['HEAD', '/check/review/'],
  ])
  assert.equal(peer.calls[0].headers.cookie, 'registry-session-' + runNamespace + '=reviewer')
  assert.equal(peer.calls[0].headers['x-private'], undefined)
})

const callContextMarkers = {
  'registry-acting-for': 'caller-party-marker',
  'registry-acting-for-actor': 'caller-actor-marker',
  'txn-token': 'caller-txn-marker',
}

function admissionHeaders(pass, digit, extra = {}) {
  return {
    'registry-call-pass': pass,
    'registry-call-id': digit.repeat(32),
    'registry-call-timeout': '1000',
    'registry-call-caller': 'eyJraW5kIjoicGVyc29uIn0',
    traceparent: '00-' + digit.repeat(32) + '-' + digit.repeat(16) + '-01',
    'x-envoy-auth-headers-to-remove': 'cookie',
    ...extra,
  }
}

function contextOf(headers) {
  const read = name => headers instanceof Headers ? headers.get(name) : headers[name] ?? null
  return [read('txn-token'), read('registry-acting-for'), read('registry-acting-for-actor')]
}

test('protected checks forward all caller context headers to check, pass, release and review doors and preserve refusals', async t => {
  const pass = 'rsp1_abcdefgh_' + 'E'.repeat(43)
  const cookie = 'registry-session-' + runNamespace + '=opaque'
  const actingForUnsupportedType = 'https://id.registrystack.org/problems/registry-platform/acting-for/unsupported'
  const problemHeaders = { 'cache-control': 'no-store', 'content-type': 'application/problem+json', 'registry-session-answer': '1' }
  const { session, peer } = await gateway(t, (incoming, response) => {
    if (incoming.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' }).end('{"claims":{}}')
      return
    }
    const unsupported = incoming.url === '/check/registry/permits/v1/records' && incoming.headers['registry-acting-for'] === undefined
    response.writeHead(403, problemHeaders).end(JSON.stringify(unsupported
      ? { type: actingForUnsupportedType, title: 'Acting for is unsupported', status: 403, code: 'acting-for.unsupported' }
      : { type: sessionProblemType + 'refused', title: 'Forbidden', status: 403, code: 'session.refused' }))
  })

  const full = ['caller-txn-marker', 'caller-party-marker', 'caller-actor-marker']
  const cases = [
    ['/check/registry/permits/v1/records', () => session.check(request('/registry/permits/v1/records', { headers: { cookie, ...callContextMarkers } })), full, false],
    ['/check/api/functions/submit', () => session.check(request('/api/functions/submit', { method: 'POST', headers: { cookie, 'txn-token': '' } })), ['', null, null], false],
    ['/check/review/', () => session.checkAs('/review/', request('/@vite/client', { method: 'HEAD', headers: { cookie, ...callContextMarkers } })), full, true],
    ['/pass/products/permits/v1/records', () => session.passCheck(request('/products/permits/v1/records', { headers: { authorization: 'Bearer ' + pass, ...callContextMarkers } })), full, false],
    ['/pass/registry-call-pass', () => session.passCheck(request('/registry-call-pass', { method: 'DELETE', headers: { authorization: 'Bearer ' + pass, 'registry-function-product-refused': 'true', ...callContextMarkers } })), full, false],
    ['/review/source/v1/proposals/p-1/review-context?accessProfile=reviewer', () => session.reviewCheck(request('/source/v1/proposals/p-1/review-context?accessProfile=reviewer', { headers: { authorization: 'Bearer casework-marker', 'x-private': 'ignored-marker', ...callContextMarkers } })), full, false],
  ]

  for (const [index, [expectedUrl, run, expectedContext, isHead]] of cases.entries()) {
    const decision = await run()
    assert.equal(decision.kind, 'answer')
    assert.equal(decision.response.status, 403)
    assert.equal(decision.response.headers.get('registry-session-answer'), '1')
    if (!isHead) assert.equal((await decision.response.json()).code, 'session.refused')
    assert.equal(peer.calls[index].url, expectedUrl)
    assert.deepEqual(contextOf(peer.calls[index].headers), expectedContext)
  }
  assert.equal(peer.calls[5].headers['x-private'], undefined)

  const unsupported = await session.check(request('/registry/permits/v1/records', { headers: { cookie } }))
  assert.equal(unsupported.kind, 'answer')
  assert.equal(unsupported.response.status, 403)
  assert.equal(unsupported.response.headers.get('registry-session-answer'), '1')
  assert.deepEqual(await unsupported.response.json(), {
    type: actingForUnsupportedType, title: 'Acting for is unsupported', status: 403, code: 'acting-for.unsupported',
  })

  const publicAnswer = await session.public(request('/session/me', { headers: { cookie, ...callContextMarkers } }))
  assert.equal(publicAnswer.status, 200)
  assert.equal(peer.calls.at(-1).url, '/session/me')
  assert.deepEqual(contextOf(peer.calls.at(-1).headers), [null, null, null])
})

test('module and pass swap allows supply only Session txn-token and registry-acting-for, overwriting once and never actor', async t => {
  const pass = 'rsp1_abcdefgh_' + 'F'.repeat(43)
  const swapTrace = '00-' + '1'.repeat(32) + '-' + '4'.repeat(16) + '-01'
  const swapRemoves = 'cookie,registry-function-authority,registry-declaration-digest,registry-bundle-digest'
  const replies = {
    '/check/registry/permits/v1/records': {
      authorization: 'Bearer session-module-marker',
      'txn-token': 'session-module-txn-marker',
      'registry-acting-for': 'session-module-party-marker',
      'registry-acting-for-actor': 'session-forged-actor-marker',
      'x-envoy-auth-headers-to-remove': 'cookie,registry-source-authorization',
    },
    '/check/api/functions/submit': admissionHeaders(pass, '1', {
      'x-envoy-auth-headers-to-remove': 'authorization,registry-acting-for,registry-acting-for-actor,txn-token',
    }),
    '/pass/products/permits/v1/records': {
      authorization: 'Bearer session-swap-marker',
      traceparent: swapTrace,
      'txn-token': 'session-swap-txn-marker',
      'registry-acting-for': 'session-swap-party-marker',
      'registry-acting-for-actor': 'session-swap-actor-marker',
      'x-envoy-auth-headers-to-remove': swapRemoves,
    },
    '/pass/products/coordinator/v1/runs': {
      authorization: 'Bearer session-service-marker',
      traceparent: swapTrace,
      'txn-token': 'session-service-txn-marker',
      'x-envoy-auth-headers-to-remove': swapRemoves + ',registry-acting-for,registry-acting-for-actor',
    },
    '/pass/products/public/v1/availability': {
      authorization: 'Bearer session-public-marker',
      'x-envoy-auth-headers-to-remove': swapRemoves + ',traceparent,registry-acting-for,registry-acting-for-actor,txn-token',
    },
  }
  const { session } = await gateway(t, (incoming, response) => response.writeHead(200, replies[incoming.url]).end())

  const moduleHeaders = new Headers()
  moduleHeaders.append('txn-token', 'caller-txn-a')
  moduleHeaders.append('txn-token', 'caller-txn-b')
  moduleHeaders.append('registry-acting-for', 'caller-party-a')
  moduleHeaders.append('registry-acting-for-actor', 'caller-actor-a')
  const moduleAllow = await session.check({ method: 'GET', target: '/registry/permits/v1/records', headers: moduleHeaders })
  assert.equal(moduleAllow.kind, 'allow')
  assert.equal(moduleAllow.headers.get('authorization'), 'Bearer session-module-marker')
  assert.deepEqual(contextOf(moduleAllow.headers), ['session-module-txn-marker', 'session-module-party-marker', null])

  assert.equal((await session.check(request('/api/functions/submit'))).kind, 'allow')
  const swaps = [
    ['/products/permits/v1/records', 'GET', callContextMarkers, 'Bearer session-swap-marker', ['session-swap-txn-marker', 'session-swap-party-marker', null], swapTrace],
    ['/products/coordinator/v1/runs', 'POST', { 'registry-acting-for': 'caller-party-marker' }, 'Bearer session-service-marker', ['session-service-txn-marker', null, null], swapTrace],
    ['/products/public/v1/availability', 'GET', { 'txn-token': 'caller-txn-marker' }, 'Bearer session-public-marker', [null, null, null], null],
  ]
  for (const [target, method, extra, auth, expectedContext, expectedTrace] of swaps) {
    const decision = await session.passCheck(request(target, { method, headers: { authorization: 'Bearer ' + pass, ...extra } }))
    assert.equal(decision.kind, 'allow')
    assert.equal(decision.headers.get('authorization'), auth)
    assert.deepEqual(contextOf(decision.headers), expectedContext)
    assert.equal(decision.headers.get('traceparent'), expectedTrace)
    assert.equal(decision.headers.get('registry-call-id'), '1'.repeat(32))
  }
})

test('original caller context headers never propagate upstream even when an allow omits them from removals', async t => {
  const pass = 'rsp1_abcdefgh_' + 'G'.repeat(43)
  const { session } = await gateway(t, (incoming, response) => {
    const headers = incoming.url === '/check/api/functions/submit'
      ? admissionHeaders(pass, '2')
      : incoming.url === '/check/'
        ? { 'x-envoy-auth-headers-to-remove': 'cookie' }
        : { authorization: 'Bearer legacy-allow-marker', 'x-envoy-auth-headers-to-remove': 'cookie' }
    response.writeHead(200, headers).end()
  })

  const decisions = [
    await session.check(request('/registry/permits/v1/records', { headers: callContextMarkers })),
    await session.check(request('/', { headers: callContextMarkers })),
    await session.check(request('/api/functions/submit', { headers: callContextMarkers })),
    await session.passCheck(request('/products/permits/v1/records', { headers: { authorization: 'Bearer ' + pass, ...callContextMarkers } })),
    await session.reviewCheck(request('/source/v1/registry?accessProfile=reviewer', { headers: { authorization: 'Bearer casework-marker', ...callContextMarkers } })),
  ]
  for (const decision of decisions) {
    assert.equal(decision.kind, 'allow')
    assert.deepEqual(contextOf(decision.headers), [null, null, null])
  }
})

test('explicit removal wins only for conflicting call context additions while preserving unrelated allow headers', async t => {
  const pass = 'rsp1_abcdefgh_' + 'H'.repeat(43)
  const swapTrace = '00-' + '3'.repeat(32) + '-' + '5'.repeat(16) + '-01'
  const replies = {
    '/check/registry/both': {
      authorization: 'Bearer module-conflict-marker',
      'txn-token': 'conflicting-txn-marker',
      'registry-acting-for': 'conflicting-party-marker',
      'x-envoy-auth-headers-to-remove': 'Cookie, Txn-Token, Registry-Acting-For, Registry-Acting-For-Actor',
    },
    '/check/registry/partial': {
      authorization: 'Bearer module-partial-marker',
      'txn-token': 'kept-txn-marker',
      'registry-acting-for': 'removed-party-marker',
      'x-envoy-auth-headers-to-remove': 'cookie,registry-acting-for,registry-acting-for-actor',
    },
    '/check/api/functions/submit': admissionHeaders(pass, '3', {
      'x-envoy-auth-headers-to-remove': 'authorization,traceparent,registry-call-pass,registry-call-id,registry-call-timeout,registry-call-caller',
    }),
    '/pass/products/permits/v1/records': {
      authorization: 'Bearer swap-conflict-marker',
      traceparent: swapTrace,
      'txn-token': 'conflicting-swap-txn-marker',
      'registry-acting-for': 'conflicting-swap-party-marker',
      'x-envoy-auth-headers-to-remove': 'cookie,txn-token,registry-acting-for,traceparent',
    },
  }
  const { session } = await gateway(t, (incoming, response) => response.writeHead(200, replies[incoming.url]).end())

  const bothRemoved = await session.check(request('/registry/both'))
  assert.equal(bothRemoved.kind, 'allow')
  assert.equal(bothRemoved.headers.get('authorization'), 'Bearer module-conflict-marker')
  assert.deepEqual(contextOf(bothRemoved.headers), [null, null, null])

  const partialRemoved = await session.check(request('/registry/partial'))
  assert.equal(partialRemoved.kind, 'allow')
  assert.deepEqual(contextOf(partialRemoved.headers), ['kept-txn-marker', null, null])

  const admitted = await session.check(request('/api/functions/submit'))
  assert.equal(admitted.kind, 'allow')
  assert.equal(admitted.headers.get('registry-call-pass'), pass)
  assert.equal(admitted.headers.get('registry-call-id'), '3'.repeat(32))
  assert.equal(admitted.headers.get('registry-call-timeout'), '1000')
  assert.equal(admitted.headers.get('registry-call-caller'), 'eyJraW5kIjoicGVyc29uIn0')
  assert.equal(admitted.headers.get('traceparent'), '00-' + '3'.repeat(32) + '-' + '3'.repeat(16) + '-01')

  const swapConflict = await session.passCheck(request('/products/permits/v1/records', { headers: { authorization: 'Bearer ' + pass } }))
  assert.equal(swapConflict.kind, 'allow')
  assert.equal(swapConflict.headers.get('authorization'), 'Bearer swap-conflict-marker')
  assert.equal(swapConflict.headers.get('traceparent'), swapTrace)
  assert.deepEqual(contextOf(swapConflict.headers), [null, null, null])
})

test('no call context header reaches a function host, page route or review upstream', async t => {
  const pass = 'rsp1_abcdefgh_' + 'J'.repeat(43)
  const replies = {
    '/check/api/functions/plain': admissionHeaders(pass, '4', callContextMarkers),
    '/check/api/functions/with-auth': admissionHeaders(pass, '4', { authorization: 'Bearer unexpected-function-auth-marker', ...callContextMarkers }),
    '/check/': { ...callContextMarkers, 'x-envoy-auth-headers-to-remove': 'cookie' },
    '/review/source/v1/proposals/p-1/review-context?accessProfile=reviewer': {
      authorization: 'Bearer review-source-marker', ...callContextMarkers, 'x-envoy-auth-headers-to-remove': 'cookie',
    },
  }
  const { session } = await gateway(t, (incoming, response) => response.writeHead(200, replies[incoming.url]).end())

  const fnPlain = await session.check(request('/api/functions/plain', { headers: callContextMarkers }))
  const fnWithAuth = await session.check(request('/api/functions/with-auth', { headers: callContextMarkers }))
  const pageAllow = await session.check(request('/', { headers: callContextMarkers }))
  const reviewAllow = await session.reviewCheck(request('/source/v1/proposals/p-1/review-context?accessProfile=reviewer', {
    headers: { authorization: 'Bearer casework-marker', ...callContextMarkers },
  }))

  for (const decision of [fnPlain, fnWithAuth, pageAllow, reviewAllow]) {
    assert.equal(decision.kind, 'allow')
    assert.deepEqual(contextOf(decision.headers), [null, null, null])
  }
  assert.equal(fnPlain.headers.get('registry-call-pass'), pass)
  assert.equal(reviewAllow.headers.get('authorization'), 'Bearer review-source-marker')
})
