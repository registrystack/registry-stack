import { strict as assert } from 'node:assert'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import { connect } from 'node:net'
import { test } from 'node:test'

import { startSessionReviewRelay } from '../review-door.mjs'
import { createSessionGateway } from '../session-gateway.mjs'
import { livenessLimit } from './preview-process.mjs'

const problemType = 'https://id.registrystack.org/problems/registry-platform/session/'
const callContextHeaders = ['registry-acting-for', 'registry-acting-for-actor', 'txn-token']
const callerContextMarkers = {
  'txn-token': 'caller-txn-marker',
  'registry-acting-for': 'caller-party-marker',
  'registry-acting-for-actor': 'caller-actor-marker',
}

const reviewContextTarget = '/source/v1/proposals/p-1/review-context?accessProfile=reviewer'

function contextHeadersOf(headers) {
  return [headers['txn-token'] ?? null, headers['registry-acting-for'] ?? null, headers['registry-acting-for-actor'] ?? null]
}

function assertNoContextHeaders(headers) {
  for (const name of callContextHeaders) assert.equal(Object.hasOwn(headers, name), false)
}

function assertReviewRefusal(answer, { head = false } = {}) {
  assert.equal(answer.status, 403)
  assert.equal(answer.headers['registry-session-answer'], '1')
  assertNoContextHeaders(answer.headers)
  if (head) {
    assert.equal(answer.body, '')
  } else {
    assert.deepEqual(JSON.parse(answer.body), {
      type: problemType + 'refused', title: 'Forbidden', status: 403, code: 'session.refused',
    })
  }
}

async function listener(t, handler) {
  const calls = []
  const server = createServer(async (incoming, response) => {
    const body = []
    for await (const chunk of incoming) body.push(chunk)
    const call = { method: incoming.method, url: incoming.url, headers: incoming.headers, body: Buffer.concat(body) }
    calls.push(call)
    await handler(incoming, response, call)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => server.close(resolve)))
  return { calls, origin: 'http://127.0.0.1:' + server.address().port }
}

function send(origin, method, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const outgoing = request(origin, { method, path, headers }, incoming => {
      const body = []
      incoming.on('data', chunk => body.push(chunk))
      incoming.once('error', reject)
      incoming.once('end', () => resolve({
        status: incoming.statusCode,
        headers: incoming.headers,
        body: Buffer.concat(body).toString('utf8'),
      }))
    })
    outgoing.once('error', reject)
    outgoing.end()
  })
}

function sendDuplicateAuthorization(origin, path) {
  const endpoint = new URL(origin)
  return new Promise((resolve, reject) => {
    const chunks = []
    const socket = connect(Number(endpoint.port), endpoint.hostname, () => socket.end([
      'GET ' + path + ' HTTP/1.1',
      'Host: ' + endpoint.host,
      'Authorization: Bearer first',
      'Authorization: Bearer second',
      'Connection: close',
      '',
      '',
    ].join('\r\n')))
    socket.on('data', chunk => chunks.push(chunk))
    socket.once('error', reject)
    socket.once('end', () => {
      const [head] = Buffer.concat(chunks).toString('utf8').split('\r\n\r\n')
      const [statusLine, ...headerLines] = head.split('\r\n')
      resolve({
        status: Number(/^HTTP\/1\.1 ([0-9]{3})/u.exec(statusLine)?.[1]),
        headers: Object.fromEntries(headerLines.map(line => {
          const separator = line.indexOf(':')
          return [line.slice(0, separator).toLowerCase(), line.slice(separator + 1).trim()]
        })),
      })
    })
  })
}

function problem(status, kind, title) {
  return new Response(JSON.stringify({
    type: problemType + kind, title, status, code: 'session.' + kind,
  }), {
    status,
    headers: {
      'cache-control': 'no-store',
      'content-type': 'application/problem+json',
      'registry-session-answer': '1',
    },
  })
}

test('the private review relay delegates the raw request to Session and forwards only its checked source bearer', async t => {
  const source = await listener(t, (_request, response) => response.writeHead(200, {
    'content-type': 'application/json',
    'set-cookie': 'registry-session=forged; Path=/',
    'registry-session-answer': 'forged',
    'registry-source-authorization': 'Bearer forged',
    'x-source-version': '1',
  }).end('{}'))
  const checks = []
  const session = {
    async reviewCheck(input) {
      checks.push(input)
      return { kind: 'allow', headers: new Headers({ authorization: 'Bearer checked-breg' }) }
    },
  }
  const relay = await startSessionReviewRelay({ port: 0, source: source.origin, session })
  t.after(() => relay.close())

  const target = '/source/v1/proposals/p-1/review-context?accessProfile=reviewer&include=answers'
  const answer = await send(relay.origin, 'HEAD', target, {
    authorization: 'Bearer checked-casework',
    cookie: 'registry-session=forged; application=ordinary',
    'proxy-authorization': 'Bearer forged-proxy',
    'registry-source-authorization': 'Bearer forged-source',
    'registry-source-profile': 'administrator',
    'registry-function-authority': 'service',
    'registry-call-pass': 'forged-pass',
    'registry-run-id': 'forged-run',
    'registry-access-reason': 'review',
    'x-source-client': 'casework',
  })

  assert.equal(checks.length, 1)
  assert.equal(checks[0].method, 'HEAD')
  assert.equal(checks[0].target, target)
  assert.equal(checks[0].headers.get('authorization'), 'Bearer checked-casework')
  assert.equal(source.calls.length, 1)
  assert.equal(source.calls[0].method, 'HEAD')
  assert.equal(source.calls[0].url, target.slice('/source'.length))
  assert.equal(source.calls[0].headers.authorization, 'Bearer checked-breg')
  assert.equal(source.calls[0].headers['registry-access-reason'], 'review')
  assert.equal(source.calls[0].headers['x-source-client'], 'casework')
  for (const forbidden of ['cookie', 'proxy-authorization', 'registry-source-authorization', 'registry-source-profile',
    'registry-function-authority', 'registry-call-pass', 'registry-run-id']) {
    assert.equal(source.calls[0].headers[forbidden], undefined)
  }
  assert.equal(answer.status, 200)
  assert.equal(answer.headers['x-source-version'], '1')
  assert.equal(answer.headers['set-cookie'], undefined)
  assert.equal(answer.headers['registry-session-answer'], undefined)
  assert.equal(answer.headers['registry-source-authorization'], undefined)
})

test('the private review relay preserves marked Session refusals and never reaches BReg', async t => {
  const source = await listener(t, (_request, response) => response.writeHead(500).end())
  const session = {
    async reviewCheck() {
      return { kind: 'answer', response: problem(401, 'expired', 'Session expired') }
    },
  }
  const relay = await startSessionReviewRelay({ port: 0, source: source.origin, session })
  t.after(() => relay.close())
  const answer = await send(relay.origin, 'GET', '/source/v1/registry?accessProfile=reviewer', {
    authorization: 'Bearer unindexed-startup-token',
  })

  assert.equal(source.calls.length, 0)
  assert.equal(answer.status, 401)
  assert.equal(answer.headers['registry-session-answer'], '1')
  assert.deepEqual(JSON.parse(answer.body), {
    type: problemType + 'expired', title: 'Session expired', status: 401, code: 'session.expired',
  })
})

test('the private review relay fails closed on a malformed allow or transport failure', async t => {
  const source = await listener(t, (_request, response) => response.writeHead(200).end())
  for (const session of [
    { reviewCheck: async () => ({ kind: 'allow', headers: new Headers() }) },
    { reviewCheck: async () => { throw new Error('private transport detail') } },
  ]) {
    const logs = []
    const relay = await startSessionReviewRelay({ port: 0, source: source.origin, session, log: line => logs.push(line) })
    const answer = await send(relay.origin, 'GET', '/source/v1/registry?accessProfile=reviewer', {
      authorization: 'Bearer checked-casework',
    })
    await relay.close()
    assert.equal(answer.status, 503)
    assert.equal(answer.headers['registry-session-answer'], '1')
    assert.doesNotMatch(logs.join('\n'), /private transport detail/u)
  }
  assert.equal(source.calls.length, 0)
})

test('the private review relay refuses duplicate Authorization before asking Session', async t => {
  const source = await listener(t, (_request, response) => response.writeHead(200).end())
  let checks = 0
  const relay = await startSessionReviewRelay({
    port: 0,
    source: source.origin,
    session: { reviewCheck: async () => { checks++; return assert.fail('Duplicate authorization reached Session') } },
  })
  t.after(() => relay.close())

  const answer = await sendDuplicateAuthorization(relay.origin, '/source/v1/registry')
  assert.equal(answer.status, 403)
  assert.equal(answer.headers['registry-session-answer'], '1')
  assert.equal(checks, 0)
  assert.equal(source.calls.length, 0)
})

test('the private review relay adopts an already-bound loopback socket', async t => {
  const reservation = createServer()
  reservation.listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  t.after(() => { if (reservation.listening) reservation.close() })
  const { port } = reservation.address()
  const script = `
    import { startSessionReviewRelay } from ${JSON.stringify(new URL('../review-door.mjs', import.meta.url).href)}
    const answer = new Response(null, { status: 401, headers: { 'registry-session-answer': '1' } })
    const relay = await startSessionReviewRelay({
      fd: 0, port: ${port}, source: 'http://127.0.0.1:1',
      session: { reviewCheck: async () => ({ kind: 'answer', response: answer }) },
    })
    process.stdout.write(relay.origin + '\\n')
  `
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
    stdio: [reservation._handle.fd, 'pipe', 'pipe'],
  })
  const closed = once(child, 'close')
  t.after(async () => { child.kill(); await closed })
  const errors = []
  child.stderr.on('data', chunk => errors.push(chunk))
  const ready = await Promise.race([
    once(child.stdout, 'data', { signal: AbortSignal.timeout(livenessLimit) }).then(([chunk]) => String(chunk).trim()),
    closed.then(() => Buffer.concat(errors).toString('utf8')),
  ])
  assert.equal(ready, 'http://127.0.0.1:' + port)
  await new Promise(resolve => reservation.close(resolve))
  const answer = await send(ready, 'GET', '/source/v1/registry', { authorization: 'Bearer fixture' })
  assert.equal(answer.status, 401)
  assert.equal(answer.headers['registry-session-answer'], '1')
})

test('the private review relay carries an ordinary CONNECT refusal', async t => {
  const source = await listener(t, (_request, response) => response.writeHead(200).end())
  const checks = []
  const relay = await startSessionReviewRelay({
    port: 0,
    source: source.origin,
    session: {
      reviewCheck: async input => {
        checks.push([input.method, input.target])
        return { kind: 'answer', response: problem(403, 'refused', 'Forbidden') }
      },
    },
  })
  t.after(() => relay.close())

  const status = await new Promise((resolve, reject) => {
    const outgoing = request(relay.origin, { method: 'CONNECT', path: '/source/v1/registry' })
    outgoing.once('response', response => { response.resume(); resolve(response.statusCode) })
    outgoing.once('connect', response => resolve(response.statusCode))
    outgoing.once('error', reject)
    outgoing.end()
  })
  assert.equal(status, 403)
  assert.deepEqual(checks, [['CONNECT', '/source/v1/registry']])
  assert.equal(source.calls.length, 0)
})

test('the private review relay forwards caller context headers to review check for refusal without reaching BReg', async t => {
  const source = await listener(t, (_request, response) => response.writeHead(200, {
    'content-type': 'application/json',
    'x-source-version': '1',
  }).end('{}'))
  const sessionPeer = await listener(t, (incoming, response) => {
    if (callContextHeaders.some(name => Object.hasOwn(incoming.headers, name))) {
      response.writeHead(403, {
        'cache-control': 'no-store',
        'content-type': 'application/problem+json',
        'registry-session-answer': '1',
      }).end(JSON.stringify({
        type: problemType + 'refused', title: 'Forbidden', status: 403, code: 'session.refused',
      }))
      return
    }
    response.writeHead(200, {
      authorization: 'Bearer checked-breg',
      'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-acting-for,registry-acting-for-actor,txn-token',
    }).end()
  })
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin,
    checkOrigin: sessionPeer.origin,
    reviewCheckOrigin: sessionPeer.origin,
    timeoutMilliseconds: 500,
  })
  const relay = await startSessionReviewRelay({ port: 0, source: source.origin, session })
  t.after(() => relay.close())

  for (const [name, marker] of Object.entries(callerContextMarkers)) {
    for (const value of [marker, '']) {
      const answer = await send(relay.origin, 'GET', reviewContextTarget, {
        authorization: 'Bearer checked-casework',
        [name]: value,
      })
      assertReviewRefusal(answer)
      const checked = sessionPeer.calls.at(-1)
      assert.equal(checked.url, '/review' + reviewContextTarget)
      assert.equal(Object.hasOwn(checked.headers, name), true)
      assert.equal(checked.headers[name], value)
    }
  }
  const headRefused = await send(relay.origin, 'HEAD', reviewContextTarget, {
    authorization: 'Bearer checked-casework',
    ...callerContextMarkers,
  })
  assertReviewRefusal(headRefused, { head: true })
  assert.deepEqual(contextHeadersOf(sessionPeer.calls.at(-1).headers), [
    callerContextMarkers['txn-token'],
    callerContextMarkers['registry-acting-for'],
    callerContextMarkers['registry-acting-for-actor'],
  ])
  assert.equal(source.calls.length, 0)

  // Control case: clean review read without caller context headers reaches BReg normally.
  const allowed = await send(relay.origin, 'GET', reviewContextTarget, {
    authorization: 'Bearer checked-casework',
    'x-source-client': 'casework',
  })
  assert.equal(allowed.status, 200)
  assert.equal(allowed.headers['x-source-version'], '1')
  assertNoContextHeaders(allowed.headers)
  assert.equal(source.calls.length, 1)
  assert.equal(source.calls[0].headers.authorization, 'Bearer checked-breg')
  assert.equal(source.calls[0].headers['x-source-client'], 'casework')
  assertNoContextHeaders(source.calls[0].headers)
})

test('the private review relay strips caller and echoed context headers even on a stubbed allow', async t => {
  const source = await listener(t, (_request, response) => response.writeHead(200, {
    'content-type': 'application/json',
    'x-source-version': '1',
    'txn-token': 'source-echo-txn-marker',
    'registry-acting-for': 'source-echo-party-marker',
    'registry-acting-for-actor': 'source-echo-actor-marker',
  }).end('{}'))
  const checks = []
  let mode = 'allow'
  const session = {
    async reviewCheck(input) {
      checks.push(input)
      if (mode === 'answer') {
        const response = problem(403, 'refused', 'Forbidden')
        response.headers.set('txn-token', 'answer-leak-txn-marker')
        response.headers.set('registry-acting-for', 'answer-leak-party-marker')
        response.headers.set('registry-acting-for-actor', 'answer-leak-actor-marker')
        return { kind: 'answer', response }
      }
      return {
        kind: 'allow',
        headers: new Headers({
          authorization: 'Bearer checked-breg',
          'txn-token': 'stub-allow-txn-marker',
          'registry-acting-for': 'stub-allow-party-marker',
          'registry-acting-for-actor': 'stub-allow-actor-marker',
        }),
      }
    },
  }
  const relay = await startSessionReviewRelay({ port: 0, source: source.origin, session })
  t.after(() => relay.close())

  for (const sent of [
    callerContextMarkers,
    { 'txn-token': '', 'registry-acting-for': '', 'registry-acting-for-actor': '' },
  ]) {
    const answer = await send(relay.origin, 'GET', reviewContextTarget, {
      authorization: 'Bearer checked-casework',
      'x-source-client': 'casework',
      ...sent,
    })
    assert.equal(answer.status, 200)
    assert.equal(answer.headers['x-source-version'], '1')
    for (const name of callContextHeaders) {
      assert.equal(checks.at(-1).headers.has(name), true)
      assert.equal(checks.at(-1).headers.get(name), sent[name])
    }
    assertNoContextHeaders(source.calls.at(-1).headers)
    assertNoContextHeaders(answer.headers)
    assert.equal(source.calls.at(-1).headers.authorization, 'Bearer checked-breg')
    assert.equal(source.calls.at(-1).headers['x-source-client'], 'casework')
  }

  mode = 'answer'
  const refused = await send(relay.origin, 'GET', reviewContextTarget, {
    authorization: 'Bearer checked-casework',
    ...callerContextMarkers,
  })
  assertReviewRefusal(refused)
  assert.equal(source.calls.length, 2)
})
