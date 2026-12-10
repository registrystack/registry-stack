import { strict as assert } from 'node:assert'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { test } from 'node:test'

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

test('a slow Session admission inside the page deadline holds its pass only until that deadline', { timeout: 2000 }, async t => {
  const pass = 'rsp1_abcdefgh_' + 'D'.repeat(43)
  const { session } = await gateway(t, async (request, response) => {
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
    response.writeHead(200, { 'x-envoy-auth-headers-to-remove': 'authorization', authorization: 'Bearer product' }).end()
  }, { timeoutMilliseconds: 3000 })
  const deadline = performance.now() + 300
  const admitted = await session.check(request('/api/functions/who'), { deadline })
  assert.equal(admitted.kind, 'allow')
  assert.equal(admitted.headers.get('registry-call-pass'), pass)

  const product = () => session.passCheck(request('/products/render/v1', { headers: { authorization: 'Bearer ' + pass } }))
  const swap = await product()
  assert.equal(swap.kind, 'allow')
  assert(Number(swap.headers.get('registry-call-timeout')) <= 250, swap.headers.get('registry-call-timeout'))
  await new Promise(resolve => setTimeout(resolve, Math.ceil(deadline - performance.now()) + 5))
  const late = await product()
  assert.equal(late.kind, 'answer')
  assert.equal(late.response.status, 503)
})

test('a checked pass can be released only through the pinned private pass door', async t => {
  const pass = 'rsp1_abcdefgh_' + 'A'.repeat(43)
  const { session, peer } = await gateway(t, (_request, response) => response.writeHead(204).end())

  assert.equal(await session.release(pass, 413), true)
  assert.equal(await session.release('not-a-pass', 503), false)
  assert.deepEqual(peer.calls.map(call => ({ method: call.method, url: call.url, headers: {
    authorization: call.headers.authorization,
    status: call.headers['registry-function-status'],
  } })), [{
    method: 'DELETE', url: '/pass/registry-call-pass', headers: {
      authorization: 'Bearer ' + pass, status: '413',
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
      'registry-session-' + otherRunNamespace + '=theirs',
      'registry-signin-' + otherRunNamespace + '=theirs',
      'rstack_dev_session_' + runNamespace + '=issuer-ours',
      'rstack_dev_session_' + otherRunNamespace + '=issuer-theirs',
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
  responseHeaders.append('set-cookie', 'registry-session-' + otherRunNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', 'registry-signin-' + otherRunNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', 'rstack_dev_session_' + runNamespace + '=forged; Path=/')
  responseHeaders.append('set-cookie', 'rstack_dev_session_' + otherRunNamespace + '=forged; Path=/')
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

// Unit tests for exported gateway helpers (#3215)

test('validIssuerSetCookie accepts a valid HTTPS cookie', async () => {
  const { validIssuerSetCookie } = await import('../gateway.mjs')
  const prefix = '__Secure-rstack_dev_session_abcd1234='
  assert.ok(validIssuerSetCookie(prefix + 'token; Path=/_rstack/issuer; Secure; HttpOnly; SameSite=Lax', prefix, true))
})

test('validIssuerSetCookie rejects missing Path on HTTPS', async () => {
  const { validIssuerSetCookie } = await import('../gateway.mjs')
  const prefix = '__Secure-rstack_dev_session_abcd1234='
  assert.equal(validIssuerSetCookie(prefix + 'token; Secure; HttpOnly', prefix, true), false)
})

test('validIssuerSetCookie rejects missing Secure on HTTPS', async () => {
  const { validIssuerSetCookie } = await import('../gateway.mjs')
  const prefix = '__Secure-rstack_dev_session_abcd1234='
  assert.equal(validIssuerSetCookie(prefix + 'token; Path=/_rstack/issuer; HttpOnly', prefix, true), false)
})

test('validIssuerSetCookie rejects missing HttpOnly on HTTPS', async () => {
  const { validIssuerSetCookie } = await import('../gateway.mjs')
  const prefix = '__Secure-rstack_dev_session_abcd1234='
  assert.equal(validIssuerSetCookie(prefix + 'token; Path=/_rstack/issuer; Secure', prefix, true), false)
})

test('validIssuerSetCookie rejects present Domain on HTTPS', async () => {
  const { validIssuerSetCookie } = await import('../gateway.mjs')
  const prefix = '__Secure-rstack_dev_session_abcd1234='
  assert.equal(validIssuerSetCookie(prefix + 'token; Path=/_rstack/issuer; Secure; HttpOnly; Domain=example.test', prefix, true), false)
})

test('validIssuerSetCookie accepts prefix-only on loopback', async () => {
  const { validIssuerSetCookie } = await import('../gateway.mjs')
  const prefix = 'rstack_dev_session_abcd1234='
  assert.ok(validIssuerSetCookie(prefix + 'token; Path=/; HttpOnly', prefix, false))
})

test('validIssuerSetCookie rejects wrong prefix', async () => {
  const { validIssuerSetCookie } = await import('../gateway.mjs')
  assert.equal(validIssuerSetCookie('other_cookie=val', 'rstack_dev_session_abcd=', false), false)
})

test('isLoopbackHost detects 127.0.0.1', async () => {
  const { isLoopbackHost } = await import('../gateway.mjs')
  assert.ok(isLoopbackHost('127.0.0.1:41000'))
  assert.ok(isLoopbackHost('127.0.0.1'))
})

test('isLoopbackHost detects [::1]', async () => {
  const { isLoopbackHost } = await import('../gateway.mjs')
  assert.ok(isLoopbackHost('[::1]:41000'))
})

test('isLoopbackHost detects localhost', async () => {
  const { isLoopbackHost } = await import('../gateway.mjs')
  assert.ok(isLoopbackHost('localhost:41000'))
  assert.ok(isLoopbackHost('Localhost:8080'))
})

test('isLoopbackHost rejects a public host', async () => {
  const { isLoopbackHost } = await import('../gateway.mjs')
  assert.equal(isLoopbackHost('preview.example.test'), false)
  assert.equal(isLoopbackHost('preview.example.test:8443'), false)
})

test('isLoopbackHost rejects empty or absent', async () => {
  const { isLoopbackHost } = await import('../gateway.mjs')
  assert.equal(isLoopbackHost(''), false)
  assert.equal(isLoopbackHost(undefined), false)
})

test('hasBrowserSignals detects Origin header', async () => {
  const { hasBrowserSignals } = await import('../gateway.mjs')
  assert.ok(hasBrowserSignals({ origin: 'https://preview.example.test' }))
})

test('hasBrowserSignals detects Sec-Fetch-Site header', async () => {
  const { hasBrowserSignals } = await import('../gateway.mjs')
  assert.ok(hasBrowserSignals({ 'sec-fetch-site': 'same-origin' }))
})

test('hasBrowserSignals detects Cookie header', async () => {
  const { hasBrowserSignals } = await import('../gateway.mjs')
  assert.ok(hasBrowserSignals({ cookie: 'session=abc' }))
})

test('hasBrowserSignals returns false without browser headers', async () => {
  const { hasBrowserSignals } = await import('../gateway.mjs')
  assert.equal(hasBrowserSignals({ host: '127.0.0.1:41000', accept: '*/*' }), false)
})
