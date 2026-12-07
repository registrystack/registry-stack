import { strict as assert } from 'node:assert'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import { test } from 'node:test'

import { startSessionReviewRelay } from '../review-door.mjs'

const problemType = 'https://id.registrystack.org/problems/registry-platform/session/'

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
