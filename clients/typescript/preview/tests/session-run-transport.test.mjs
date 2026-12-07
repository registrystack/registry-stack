import { strict as assert } from 'node:assert'
import { createServer, request as httpRequest } from 'node:http'
import { test } from 'node:test'

import { functionCallHeaders, functionDoorHeaders } from '../call-pass.mjs'
import { createSessionPassForwarder, sessionProductAliases } from '../gateway.mjs'
import { createSessionGateway } from '../session-gateway.mjs'

async function listen(t, handler, { capture = true } = {}) {
  const calls = []
  const server = createServer(async (request, response) => {
    if (!capture) {
      await handler(request, response)
      return
    }
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    const call = { headers: request.headers, body: Buffer.concat(chunks).toString() }
    calls.push(call)
    await handler(request, response, call)
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  return { origin: 'http://127.0.0.1:' + server.address().port, calls }
}

test('a checked Session product upload keeps its known length instead of becoming chunked', { timeout: 3000 }, async t => {
  const product = await listen(t, (_request, response) => response.writeHead(204).end())
  const session = {
    async passCheck({ headers }) {
      const checked = new Headers({
        authorization: 'Bearer checked-product-token',
        [functionCallHeaders.id]: '1'.repeat(32),
        [functionCallHeaders.timeout]: '1000',
      })
      for (const name of ['content-length', 'content-type', 'transfer-encoding']) {
        const value = headers.get(name)
        if (value !== null) checked.set(name, value)
      }
      return {
        kind: 'allow',
        headers: checked,
      }
    },
    accessActor() {
      return { actor: 'renderer', profile: null }
    },
  }
  const forward = createSessionPassForwarder({
    session,
    products: { render: { origin: product.origin, kind: 'render' } },
  })
  const door = await listen(t, forward, { capture: false })
  const answer = await fetch(door.origin + '/products/render/v1/render', {
    method: 'POST',
    headers: { 'content-length': '2', 'content-type': 'application/json', [functionDoorHeaders.authority]: 'caller' },
    body: '{}',
  })
  const empty = await fetch(door.origin + '/products/render/v1/render', {
    method: 'POST',
    headers: { 'content-length': '0', 'content-type': 'application/json', [functionDoorHeaders.authority]: 'caller' },
  })
  const rawRequest = (method, body) => new Promise((resolve, reject) => {
    const request = httpRequest(door.origin + '/products/render/v1/render', {
      method, headers: { [functionDoorHeaders.authority]: 'caller' },
    }, response => {
      response.resume()
      response.once('end', () => resolve(response.statusCode))
    })
    request.once('error', reject)
    if (body !== undefined) request.write(body)
    request.end()
  })
  const unframed = await rawRequest('DELETE')
  const chunked = await rawRequest('PUT', '{}')

  assert.equal(answer.status, 204)
  assert.equal(empty.status, 204)
  assert.equal(unframed, 204)
  assert.equal(chunked, 204)
  assert.deepEqual(product.calls.map(call => ({
    body: call.body,
    contentLength: call.headers['content-length'],
    transferEncoding: call.headers['transfer-encoding'],
  })), [
    { body: '{}', contentLength: '2', transferEncoding: undefined },
    { body: '', contentLength: '0', transferEncoding: undefined },
    { body: '', contentLength: undefined, transferEncoding: undefined },
    { body: '{}', contentLength: undefined, transferEncoding: 'chunked' },
  ])
})

test('a checked Session caller product call uses its remaining function deadline', { timeout: 1000 }, async t => {
  await checkProductDeadline(t, 'caller')
})

test('a checked Session service product call uses its remaining function deadline', { timeout: 1000 }, async t => {
  await checkProductDeadline(t, 'service')
})

async function checkProductDeadline(t, authority) {
  const product = await listen(t, (_request, response) => {
    response.writeHead(200, { 'content-type': 'application/json' })
    response.write('{')
    const timer = setTimeout(() => response.end('}'), 150)
    response.once('close', () => clearTimeout(timer))
  })
  const session = {
    async passCheck({ headers }) {
      assert.equal(headers.get(functionCallHeaders.timeout), '900')
      assert.equal(headers.get(functionDoorHeaders.authority), authority)
      return {
        kind: 'allow',
        headers: new Headers({
          authorization: 'Bearer checked-product-token',
          [functionCallHeaders.id]: '1'.repeat(32),
          [functionCallHeaders.timeout]: '30',
        }),
      }
    },
    accessActor() {
      assert.equal(authority, 'caller')
      return { actor: 'renderer', profile: null }
    },
    accessService(_headers, reference) {
      assert.equal(authority, 'service')
      assert.equal(reference, 'render')
      return { profile: null }
    },
  }
  const forward = createSessionPassForwarder({
    session,
    products: { render: { origin: product.origin, kind: 'render' } },
    serviceProducts: { render: { origin: product.origin, kind: 'render' } },
  })
  const door = await listen(t, async (request, response) => {
    await forward(request, response)
  }, { capture: false })

  const answer = await fetch(door.origin + '/products/render/v1/render', {
    headers: { [functionCallHeaders.timeout]: '900', [functionDoorHeaders.authority]: authority },
  })

  assert.equal(answer.status, 504)
  assert.equal(answer.headers.get(functionCallHeaders.id), '1'.repeat(32))
  assert.equal(answer.headers.get('registry-function-outcome'), 'unknown')
  assert.equal((await answer.json()).code, 'function.timeout')
}

test('the Session client carries only a checked pass remaining deadline', { timeout: 2000 }, async t => {
  const pass = 'rsp1_abcdefgh_' + 'A'.repeat(43)
  const issuer = await listen(t, async (request, response) => {
    if (request.url.startsWith('/check/')) {
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'authorization,cookie',
        [functionCallHeaders.pass]: pass,
        [functionCallHeaders.id]: '1'.repeat(32),
        [functionCallHeaders.timeout]: '500',
        [functionCallHeaders.caller]: 'eyJraW5kIjoicGVyc29uIn0',
        traceparent: '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01',
      }).end()
      return
    }
    if (request.method === 'DELETE' && request.url === '/pass/registry-call-pass') {
      response.writeHead(204).end()
      return
    }
    if (request.url.startsWith('/pass/')) {
      await new Promise(resolve => setTimeout(resolve, 30))
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'authorization,cookie',
        authorization: 'Bearer checked-product-token',
      }).end()
      return
    }
    response.writeHead(404).end()
  })
  const session = createSessionGateway({
    checkOrigin: issuer.origin,
    passCheckOrigin: issuer.origin,
    publicOrigin: issuer.origin,
  })
  const admission = await session.check({
    method: 'GET',
    target: '/api/functions/render',
    headers: new Headers(),
  })
  assert.equal(admission.kind, 'allow')

  const swap = await session.passCheck({
    method: 'GET',
    target: '/products/render/v1/render',
    headers: new Headers({
      authorization: 'Bearer ' + pass,
      [functionCallHeaders.timeout]: '900',
    }),
  })
  const remaining = Number(swap.headers?.get(functionCallHeaders.timeout))
  assert.equal(swap.kind, 'allow')
  assert(remaining >= 1 && remaining < 500)

  const secondSwap = await session.passCheck({
    method: 'GET',
    target: '/products/render/v1/render',
    headers: new Headers({ authorization: 'Bearer ' + pass }),
  })
  assert.equal(secondSwap.kind, 'allow')
  assert(Number(secondSwap.headers.get(functionCallHeaders.timeout)) < remaining)

  const release = await session.passCheck({
    method: 'DELETE',
    target: '/registry-call-pass',
    headers: new Headers({ authorization: 'Bearer ' + pass }),
  })
  assert.equal(release.kind, 'answer')
  assert.equal(release.response.status, 204)
  const afterRelease = await session.passCheck({
    method: 'GET',
    target: '/products/render/v1/render',
    headers: new Headers({ authorization: 'Bearer ' + pass }),
  })
  assert.equal(afterRelease.kind, 'answer')
  assert.equal(afterRelease.response.status, 503)
})

test('Session startup aliases only function references whose runtime target was checked', () => {
  const products = {
    'casework-runtime': { origin: 'http://127.0.0.1:49152', kind: 'casework' },
  }
  const aliases = sessionProductAliases([
    { id: 'casework-runtime', functionReference: 'casework' },
    { id: 'coordinator-runtime', functionReference: 'coordinator' },
    { id: 'evidence-runtime', functionReference: 'evidence' },
  ], products)

  assert.deepEqual([...aliases], [['casework', 'casework-runtime']])
  assert.doesNotThrow(() => createSessionPassForwarder({
    products,
    aliases,
    session: { passCheck() {}, accessActor() {} },
  }))
})
