import { strict as assert } from 'node:assert'
import { createHash } from 'node:crypto'
import { createServer, request as httpRequest } from 'node:http'
import { test } from 'node:test'

import { createCallPasses, functionCallHeaders, functionDoorHeaders, startCallListener } from '../call-pass.mjs'
import { createSessionPassForwarder, sessionProductAliases } from '../gateway.mjs'
import { createSessionGateway } from '../session-gateway.mjs'
import { livenessLimit } from './preview-process.mjs'

async function listen(t, handler, { capture = true } = {}) {
  const calls = []
  const server = createServer(async (request, response) => {
    if (!capture) {
      await handler(request, response)
      return
    }
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    const call = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks).toString() }
    calls.push(call)
    await handler(request, response, call)
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  return { origin: 'http://127.0.0.1:' + server.address().port, calls }
}

test('a checked Session product upload keeps its known length instead of becoming chunked', { timeout: livenessLimit }, async t => {
  const product = await listen(t, (_request, response) => response.writeHead(204).end())
  const session = {
    async passCheck({ headers }) {
      const checked = new Headers({
        authorization: 'Bearer checked-product-token',
        [functionCallHeaders.id]: '1'.repeat(32),
        [functionCallHeaders.timeout]: '10000',
      })
      for (const name of ['content-length', 'content-type', 'registry-document-type', 'transfer-encoding']) {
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
    products: { 'document-generation': { origin: product.origin, kind: 'document-generation' } },
  })
  const door = await listen(t, forward, { capture: false })
  const answer = await fetch(door.origin + '/products/document-generation/v1/render', {
    method: 'POST',
    headers: { 'content-length': '2', 'content-type': 'application/json', 'registry-document-type': 'passport',
      [functionDoorHeaders.authority]: 'caller' },
    body: '{}',
  })
  const empty = await fetch(door.origin + '/products/document-generation/v1/render', {
    method: 'POST',
    headers: { 'content-length': '0', 'content-type': 'application/json', [functionDoorHeaders.authority]: 'caller' },
  })
  const rawRequest = (method, body) => new Promise((resolve, reject) => {
    const request = httpRequest(door.origin + '/products/document-generation/v1/render', {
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
  assert.deepEqual(product.calls.map(call => call.headers['registry-document-type']), ['passport', undefined, undefined, undefined])
})

test('a checked Session product budget can reach 900 seconds without the answer margin', async t => {
  const product = await listen(t, (_request, response) => response.writeHead(204).end())
  let remaining = 900_000
  const session = {
    async passCheck() {
      return { kind: 'allow', headers: new Headers({
        authorization: 'Bearer checked-product-token',
        [functionCallHeaders.id]: '1'.repeat(32),
        [functionCallHeaders.timeout]: String(remaining),
      }) }
    },
    accessActor() {
      return { actor: 'renderer', profile: null }
    },
  }
  const forward = createSessionPassForwarder({
    session, products: { 'document-generation': { origin: product.origin, kind: 'document-generation' } },
  })
  const door = await listen(t, forward, { capture: false })
  const swap = () => fetch(door.origin + '/products/document-generation/v1/render', {
    headers: { [functionDoorHeaders.authority]: 'caller' },
  })
  const timeout = t.mock.method(AbortSignal, 'timeout')
  const accepted = await swap()
  remaining = 900_001
  const refused = await swap()
  assert.equal(refused.status, 503)
  assert.equal((await refused.json()).code, 'session.unavailable')
  assert.equal(accepted.status, 204)
  assert.equal(product.calls.length, 1)
  assert.deepEqual(timeout.mock.calls.map(call => call.arguments[0]), [900_000])
})

test('a checked Session caller product call uses its remaining function deadline', { timeout: livenessLimit }, async t => {
  await checkProductDeadline(t, 'caller')
})

test('a checked Session service product call uses its remaining function deadline', { timeout: livenessLimit }, async t => {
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
      assert.equal(reference, 'document-generation')
      return { profile: null }
    },
  }
  const forward = createSessionPassForwarder({
    session,
    products: { 'document-generation': { origin: product.origin, kind: 'document-generation' } },
    serviceProducts: { 'document-generation': { origin: product.origin, kind: 'document-generation' } },
  })
  const door = await listen(t, async (request, response) => {
    await forward(request, response)
  }, { capture: false })

  const answer = await fetch(door.origin + '/products/document-generation/v1/render', {
    headers: { [functionCallHeaders.timeout]: '900', [functionDoorHeaders.authority]: authority },
  })

  assert.equal(answer.status, 504)
  assert.equal(answer.headers.get(functionCallHeaders.id), '1'.repeat(32))
  assert.equal(answer.headers.get('registry-function-outcome'), 'unknown')
  assert.equal((await answer.json()).code, 'function.timeout')
}

test('the Session client carries only a checked pass remaining deadline', { timeout: livenessLimit }, async t => {
  const pass = 'rsp1_abcdefgh_' + 'A'.repeat(43)
  const issuer = await listen(t, async (request, response) => {
    if (request.url.startsWith('/check/')) {
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'authorization,cookie',
        [functionCallHeaders.pass]: pass,
        [functionCallHeaders.id]: '1'.repeat(32),
        [functionCallHeaders.timeout]: '5000',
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
    target: '/products/document-generation/v1/render',
    headers: new Headers({
      authorization: 'Bearer ' + pass,
      [functionCallHeaders.timeout]: '9000',
    }),
  })
  const remaining = Number(swap.headers?.get(functionCallHeaders.timeout))
  assert.equal(swap.kind, 'allow')
  assert(remaining >= 1 && remaining < 5000)

  const secondSwap = await session.passCheck({
    method: 'GET',
    target: '/products/document-generation/v1/render',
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
    target: '/products/document-generation/v1/render',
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
    { id: 'notifications-runtime', functionReference: 'notifications' },
    { id: 'evidence-runtime', functionReference: 'evidence' },
  ], products)

  assert.deepEqual([...aliases], [['casework', 'casework-runtime']])
  assert.doesNotThrow(() => createSessionPassForwarder({
    products,
    aliases,
    session: { passCheck() {}, accessActor() {} },
  }))
})

function contextHeadersOf(headers) {
  const read = name => headers instanceof Headers ? headers.get(name) : headers[name] ?? null
  return [read('txn-token'), read('registry-acting-for'), read('registry-acting-for-actor')]
}

test('pass-swap product relay delivers allowed Session context headers across asCaller, asService, public and refused hops', async t => {
  const pass = 'rsp1_abcdefgh_' + 'P'.repeat(43)
  const callId = '4'.repeat(32)
  const swapTrace = '00-' + callId + '-' + '5'.repeat(16) + '-01'
  const swapRemoves = 'cookie,registry-function-authority,registry-declaration-digest,registry-bundle-digest'
  const callerBearer = 'Bearer e30.' + Buffer.from(JSON.stringify({ rstack_dev_actor: 'applicant' })).toString('base64url') + '.signature'
  const serviceBearer = 'Bearer e30.' + Buffer.from(JSON.stringify({ client_id: 'svc-writer' })).toString('base64url') + '.signature'
  const publicBearer = 'Bearer e30.' + Buffer.from(JSON.stringify({ client_id: 'svc-public' })).toString('base64url') + '.signature'
  const problemHeaders = { 'cache-control': 'no-store', 'content-type': 'application/problem+json', 'registry-session-answer': '1' }

  let mode = 'asCallerParty'
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url.startsWith('/check/')) {
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'authorization,cookie,registry-acting-for,registry-acting-for-actor,txn-token',
        [functionCallHeaders.pass]: pass,
        [functionCallHeaders.id]: callId,
        [functionCallHeaders.timeout]: '60000',
        [functionCallHeaders.caller]: 'eyJraW5kIjoicGVyc29uIn0',
        traceparent: '00-' + callId + '-' + '2'.repeat(16) + '-01',
      }).end()
      return
    }
    if (request.headers['txn-token'] !== undefined || request.headers['registry-acting-for'] !== undefined
      || request.headers['registry-acting-for-actor'] !== undefined) {
      response.writeHead(403, problemHeaders).end(JSON.stringify({
        type: 'https://id.registrystack.org/problems/registry-platform/session/refused',
        title: 'Forbidden', status: 403, code: 'session.refused',
      }))
      return
    }
    if (mode === 'unsupported') {
      response.writeHead(403, problemHeaders).end(JSON.stringify({
        type: 'https://id.registrystack.org/problems/registry-platform/acting-for/unsupported',
        title: 'Acting for is unsupported', status: 403, code: 'acting-for.unsupported',
      }))
      return
    }
    if (mode === 'asCallerParty') {
      response.writeHead(200, {
        authorization: callerBearer,
        traceparent: swapTrace,
        'txn-token': 'swap-caller-txn-marker',
        'registry-acting-for': 'swap-caller-party-marker',
        'registry-acting-for-actor': 'swap-forged-actor-marker',
        'x-session-extra': 'swap-extra-marker',
        'x-envoy-auth-headers-to-remove': swapRemoves + ',registry-acting-for-actor',
      }).end()
      return
    }
    if (mode === 'asCallerOrdinary') {
      response.writeHead(200, {
        authorization: callerBearer,
        traceparent: swapTrace,
        'txn-token': 'swap-ordinary-txn-marker',
        'x-envoy-auth-headers-to-remove': swapRemoves + ',registry-acting-for,registry-acting-for-actor',
      }).end()
      return
    }
    if (mode === 'asService') {
      response.writeHead(200, {
        authorization: serviceBearer,
        traceparent: swapTrace,
        'txn-token': 'swap-service-txn-marker',
        'x-envoy-auth-headers-to-remove': swapRemoves + ',registry-acting-for,registry-acting-for-actor',
      }).end()
      return
    }
    response.writeHead(200, {
      authorization: publicBearer,
      'x-envoy-auth-headers-to-remove': swapRemoves + ',traceparent,registry-acting-for,registry-acting-for-actor,txn-token',
    }).end()
  })

  const product = await listen(t, (_request, response) => {
    response.writeHead(200, {
      'content-type': 'application/json',
      traceparent: swapTrace,
      'txn-token': 'product-echo-txn-marker',
      'registry-acting-for': 'product-echo-party-marker',
      'registry-acting-for-actor': 'product-echo-actor-marker',
    }).end('{"ok":true}')
  })
  const notifications = await listen(t, (_request, response) => {
    response.writeHead(201, {
      'content-type': 'application/json',
      traceparent: swapTrace,
      'txn-token': 'notifications-echo-txn-marker',
      'registry-acting-for': 'notifications-echo-party-marker',
    }).end('{"run":"ok"}')
  })

  const session = createSessionGateway({
    checkOrigin: sessionPeer.origin,
    passCheckOrigin: sessionPeer.origin,
    publicOrigin: sessionPeer.origin,
    products: {
      'permit-runtime': { origin: product.origin, actorProfiles: { applicant: 'permit-applicant' } },
    },
    serviceProducts: {
      notifications: { runtimeId: 'notifications-runtime', origin: notifications.origin, clientProfiles: { 'svc-writer': null } },
      publicPermits: { runtimeId: 'permit-runtime', origin: product.origin, clientProfiles: { 'svc-public': 'permit-public' } },
    },
  })
  assert.equal((await session.check({ method: 'POST', target: '/api/functions/submit', headers: new Headers() })).kind, 'allow')

  const forward = createSessionPassForwarder({
    session,
    products: { 'permit-runtime': { origin: product.origin, kind: 'breg' } },
    aliases: new Map([['permits', 'permit-runtime']]),
    serviceProducts: {
      notifications: { origin: notifications.origin, kind: 'notifications' },
      publicPermits: { origin: product.origin, kind: 'breg' },
    },
  })
  const door = await listen(t, forward, { capture: false })
  const baseHeaders = {
    authorization: 'Bearer ' + pass,
    [functionDoorHeaders.declarationDigest]: 'd'.repeat(64),
    [functionDoorHeaders.bundleDigest]: 'b'.repeat(64),
  }

  // asCaller with party through an aliased product reference, preserving upload length, accessProfile and traceparent.
  const uploadBody = '{"draft":true}'
  const callerParty = await fetch(door.origin + '/products/permits/v1/records/permits', {
    method: 'POST',
    headers: {
      ...baseHeaders,
      [functionDoorHeaders.authority]: 'caller',
      'content-type': 'application/json',
      'content-length': String(uploadBody.length),
    },
    body: uploadBody,
  })
  assert.equal(callerParty.status, 200)
  assert.equal(callerParty.headers.get('traceparent'), swapTrace)
  assert.deepEqual(contextHeadersOf(callerParty.headers), [null, null, null])
  assert.equal(product.calls.length, 1)
  assert.equal(product.calls[0].url, '/v1/records/permits?accessProfile=permit-applicant')
  assert.equal(product.calls[0].headers.authorization, callerBearer)
  assert.equal(product.calls[0].headers['content-length'], String(uploadBody.length))
  assert.equal(product.calls[0].body, uploadBody)
  assert.equal(product.calls[0].headers.traceparent, swapTrace)
  assert.deepEqual(contextHeadersOf(product.calls[0].headers), ['swap-caller-txn-marker', 'swap-caller-party-marker', null])
  assert.equal(product.calls[0].headers['x-session-extra'], undefined)

  // asCaller ordinary (no party): txn-token alone, no registry-acting-for.
  mode = 'asCallerOrdinary'
  const callerOrdinary = await fetch(door.origin + '/products/permits/v1/records/permits', {
    headers: { ...baseHeaders, [functionDoorHeaders.authority]: 'caller' },
  })
  assert.equal(callerOrdinary.status, 200)
  assert.equal(product.calls.length, 2)
  assert.equal(product.calls[1].url, '/v1/records/permits?accessProfile=permit-applicant')
  assert.deepEqual(contextHeadersOf(product.calls[1].headers), ['swap-ordinary-txn-marker', null, null])

  // asService (Notifications): txn-token alone, never registry-acting-for or actor, response echo stripped.
  mode = 'asService'
  const serviceCall = await fetch(door.origin + '/products/notifications/v1/messages', {
    method: 'POST',
    headers: { ...baseHeaders, [functionDoorHeaders.authority]: 'service', 'content-type': 'application/json' },
    body: '{}',
  })
  assert.equal(serviceCall.status, 201)
  assert.deepEqual(contextHeadersOf(serviceCall.headers), [null, null, null])
  assert.equal(notifications.calls.length, 1)
  assert.equal(notifications.calls[0].url, '/v1/messages')
  assert.equal(notifications.calls[0].headers.authorization, serviceBearer)
  assert.equal(notifications.calls[0].headers.traceparent, swapTrace)
  assert.deepEqual(contextHeadersOf(notifications.calls[0].headers), ['swap-service-txn-marker', null, null])

  // Public pass swap: no context headers and no traceparent.
  mode = 'public'
  const publicCall = await fetch(door.origin + '/products/publicPermits/v1/records/permits', {
    headers: { ...baseHeaders, [functionDoorHeaders.authority]: 'service' },
  })
  assert.equal(publicCall.status, 200)
  assert.equal(product.calls.length, 3)
  assert.equal(product.calls[2].url, '/v1/records/permits?accessProfile=permit-public')
  assert.equal(product.calls[2].headers.authorization, publicBearer)
  assert.equal(product.calls[2].headers.traceparent, undefined)
  assert.deepEqual(contextHeadersOf(product.calls[2].headers), [null, null, null])

  // Caller-supplied context headers and acting-for.unsupported refuse with zero product hops.
  const refusedCaller = await fetch(door.origin + '/products/permits/v1/records/permits', {
    headers: {
      ...baseHeaders,
      [functionDoorHeaders.authority]: 'caller',
      'txn-token': 'caller-txn-marker',
      'registry-acting-for': 'caller-party-marker',
      'registry-acting-for-actor': 'caller-actor-marker',
    },
  })
  assert.equal(refusedCaller.status, 403)
  assert.equal((await refusedCaller.json()).code, 'session.refused')

  mode = 'unsupported'
  const refusedUnsupported = await fetch(door.origin + '/products/permits/v1/records/permits', {
    headers: { ...baseHeaders, [functionDoorHeaders.authority]: 'caller' },
  })
  assert.equal(refusedUnsupported.status, 403)
  assert.equal((await refusedUnsupported.json()).code, 'acting-for.unsupported')
  assert.equal(product.calls.length, 3)
  assert.equal(notifications.calls.length, 1)

  // A stubbed passCheck carrying actor or extra checked headers never blindly passes them through.
  const stubForward = createSessionPassForwarder({
    session: {
      async passCheck() {
        return {
          kind: 'allow',
          headers: new Headers({
            authorization: callerBearer,
            [functionCallHeaders.id]: callId,
            [functionCallHeaders.timeout]: '10000',
            traceparent: swapTrace,
            'txn-token': 'stub-swap-txn-marker',
            'registry-acting-for': 'stub-swap-party-marker',
            'registry-acting-for-actor': 'stub-swap-actor-marker',
            'x-checked-extra': 'stub-swap-extra-marker',
          }),
        }
      },
      accessActor() {
        return { actor: 'applicant', profile: 'permit-applicant' }
      },
    },
    products: { 'permit-runtime': { origin: product.origin, kind: 'breg' } },
    aliases: new Map([['permits', 'permit-runtime']]),
  })
  const stubDoor = await listen(t, stubForward, { capture: false })
  assert.equal((await fetch(stubDoor.origin + '/products/permits/v1/records/permits', {
    headers: { [functionDoorHeaders.authority]: 'caller' },
  })).status, 200)
  assert.equal(product.calls.length, 4)
  assert.deepEqual(contextHeadersOf(product.calls[3].headers), ['stub-swap-txn-marker', 'stub-swap-party-marker', null])
  assert.equal(product.calls[3].headers['x-checked-extra'], undefined)

  await t.test('a checked Session pass preserves BReg parties pagination without adding accessProfile', async () => {
    mode = 'asCallerOrdinary'
    const before = product.calls.length
    const path = '/v1/acting-for/parties?limit=5&cursor=next_page'
    const url = door.origin + '/products/permits' + path
    const headers = { ...baseHeaders, [functionDoorHeaders.authority]: 'caller' }
    const refused = await fetch(url + '&accessProfile=other', { headers })
    assert.equal(refused.status, 403)
    assert.equal((await refused.json()).code, 'session.refused')
    assert.equal(product.calls.length, before)
    assert.equal((await fetch(url, { headers })).status, 200)
    const swap = sessionPeer.calls.at(-1)
    assert.equal(swap.url, '/pass/products/permits' + path)
    assert.equal(swap.headers[functionDoorHeaders.authority], 'caller')
    assert.equal(product.calls.length, before + 1)
    const call = product.calls.at(-1)
    assert.equal(call.method, 'GET')
    assert.equal(call.headers.authorization, callerBearer)
    assert.deepEqual(contextHeadersOf(call.headers), ['swap-ordinary-txn-marker', null, null])
    assert.equal(call.url, path)
  })
})

test('a checked Session product answer is relayed whole up to 8 MiB and refused as an upstream failure past it', async t => {
  const limit = 8 * 1024 * 1024
  const whole = '/v1/statistics/births/releases/2026-Q1/versions/1'
  const digestOf = bytes => 'sha-256=:' + createHash('sha256').update(bytes).digest('base64') + ':'
  const product = await listen(t, (request, response) => {
    const bytes = Buffer.alloc(request.url === whole ? limit : limit + 1, 0x20)
    response.writeHead(200, {
      'content-type': 'application/json', 'cache-control': 'no-store', vary: 'authorization, accept', 'repr-digest': digestOf(bytes),
    }).end(bytes)
  })
  const session = {
    async passCheck() {
      return { kind: 'allow', headers: new Headers({
        authorization: 'Bearer checked-product-token',
        [functionCallHeaders.id]: '1'.repeat(32),
        [functionCallHeaders.timeout]: '60000',
      }) }
    },
    accessActor() {
      return { actor: 'publisher', profile: null }
    },
  }
  const forward = createSessionPassForwarder({ session, products: { births: { origin: product.origin, kind: 'breg' } } })
  const logs = []
  const listener = await startCallListener({ passes: createCallPasses(), foreign: forward, log: line => logs.push(line) })
  t.after(() => listener.close())
  const read = path => fetch(listener.origin + '/products/births' + path, {
    headers: { authorization: 'Bearer rsp1_abcdefgh_' + 'A'.repeat(43), [functionDoorHeaders.authority]: 'caller' },
  })

  const relayed = await read(whole)
  const body = Buffer.from(await relayed.arrayBuffer())
  assert.equal(relayed.status, 200)
  assert.equal(body.length, limit)
  assert.equal(relayed.headers.get('repr-digest'), digestOf(body))

  const over = await read('/v1/statistics/births/releases/2026-Q1/versions/2')
  assert.equal(over.status, 502)
  assert.equal(over.headers.get(functionCallHeaders.id), '1'.repeat(32))
  assert.equal(over.headers.get('registry-function-outcome'), 'unknown')
  assert.equal((await over.json()).code, 'function.upstream-failed')
  assert.deepEqual(logs, [])
})
