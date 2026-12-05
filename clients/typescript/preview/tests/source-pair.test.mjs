import { strict as assert } from 'node:assert'
import { createServer } from 'node:http'
import { connect } from 'node:net'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { actorGatewayOptions, compileRoutes, startPreviewGateway } from '../gateway.mjs'
import { sourcePairShapes } from '../source-pair.mjs'
import { RegistryError, Transport } from '../../core.ts'
import { readAuthorization } from '../config.mjs'
import { Client as Casework } from '../../generated/casework.ts'
import { caseworkCommands } from '../../tasks/casework.ts'

// For a Casework product, the preview sends the review calls that need the
// reviewer's source credential the way the session service does in a deployment.
const shapeFile = fileURLToPath(new URL('../../../../products/casework/contracts/source-pair-routes.json', import.meta.url))
const task = '00000000-0000-4000-8000-00000000000a'
const caseworkToken = 'Bearer officer.casework'
const bregToken = 'Bearer officer.breg'
const security = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'" }

const traceparent = '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01'
const expand = path => path.replace(/\{[^{}]+\}/gu, task)
const routesOf = shapes => {
  const routes = {}
  for (const { method, path } of shapes) (routes[method.toLowerCase()] ??= []).push(path)
  return routes
}

test('the preview sends exactly the Casework shapes that take a source credential', async () => {
  const { shapes } = JSON.parse(await readFile(shapeFile, 'utf8'))
  const key = ({ method, path, query, headers, jsonBody }) => method + ' ' + path + ' ' + [...query].sort().join(',')
    + ' ' + [...headers].sort().join(',') + ' ' + jsonBody
  assert.equal(shapes.length, 25)
  assert.deepEqual(sourcePairShapes.map(key).sort(), shapes.map(key).sort())
})

test('routes compile PUT and DELETE and the review request placeholder', () => {
  const allows = compileRoutes({ put: ['/v1/review-tasks/{taskId}/draft'], delete: ['/v1/review-tasks/{taskId}/draft'],
    get: ['/v1/review-requests/{requestId}/clocks'] })
  assert.equal(allows('PUT', '/v1/review-tasks/' + task + '/draft'), true)
  assert.equal(allows('DELETE', '/v1/review-tasks/' + task + '/draft'), true)
  assert.equal(allows('GET', '/v1/review-requests/' + task + '/clocks'), true)
  assert.equal(allows('POST', '/v1/review-tasks/' + task + '/draft'), false)
})

test('an actor gateway pairs a current-source Casework product with its own BReg credential and profile', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-pair-'))
  t.after(() => rm(root, { recursive: true }))
  const file = async name => {
    const path = join(root, name)
    await writeFile(path, 'Authorization: Bearer ' + name + '\n', { mode: 0o600 })
    return path
  }
  const product = async (name, profile) => ({ baseUrl: 'http://127.0.0.1:9', profile, authorizationFile: await file(name) })
  const options = async sourcePair => actorGatewayOptions({
    product: { id: 'permits' },
    // The run marks a Casework product whose context provider reads current
    // source data with the reviewer's own BReg credential.
    routeProducts: [{ id: 'review', kind: 'casework', ...sourcePair }, { id: 'flow', kind: 'coordinator', sourcePair: true }],
    preview: { page: '/', functions: [], actors: { officer: { casework: { get: ['/v1/review-tasks'] } }, clerk: {} } },
  }, [
    { name: 'officer', port: 0, products: { permits: await product('officer.breg', 'permit-reviewer'),
      review: await product('officer.casework', 'permit-officer'), flow: await product('officer.flow', null) } },
    { name: 'clerk', port: 0, products: { review: await product('clerk.casework', 'permit-officer') } },
  ])
  const [officer, clerk] = await options({ sourcePair: true })
  assert.equal(officer.products.review.sourcePair.profile, 'permit-reviewer')
  assert.equal(await officer.products.review.sourcePair.authorization(), 'Bearer officer.breg')
  assert.equal(officer.products.permits.sourcePair, undefined)
  assert.equal(officer.products.flow.sourcePair, undefined)
  // Without a BReg credential there is nothing to pair.
  assert.equal(clerk.products.review.sourcePair, undefined)
  // A submitted-only Casework project gets no pair, even for an actor with a BReg grant.
  for (const submittedOnly of [{}, { sourcePair: false }]) {
    const [plain] = await options(submittedOnly)
    assert.equal(plain.products.review.sourcePair, undefined, JSON.stringify(submittedOnly))
  }
})

test('a submitted-only Casework inbox keeps the pinned profile and gets no source credential', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-pair-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const seen = []
  const upstream = createServer((request, response) => {
    seen.push(request)
    response.writeHead(200, { 'content-type': 'application/json' }).end('{"items":[]}')
  })
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => upstream.close(resolve)))
  const credential = async name => {
    const path = join(root, name)
    await writeFile(path, 'Authorization: Bearer ' + name + '\n', { mode: 0o600 })
    return path
  }
  const baseUrl = 'http://127.0.0.1:' + upstream.address().port
  const preview = { page: '/', functions: [], actors: { officer: { casework: { get: ['/v1/review-tasks'] } } } }
  const [options] = actorGatewayOptions({ product: { id: 'permits' }, routeProducts: [{ id: 'review', kind: 'casework' }], preview }, [
    { name: 'officer', port: 0, products: {
      permits: { baseUrl, profile: 'permit-reviewer', authorizationFile: await credential('officer.breg') },
      review: { baseUrl, profile: 'permit-officer', authorizationFile: await credential('officer.casework') } } },
  ])
  const gateway = await startPreviewGateway({ ...options, origin: null, application: 'http://127.0.0.1:1', publicDirectory: root, preview })
  t.after(() => gateway.close())
  const answer = await fetch(gateway.origin + '/registry/review/v1/review-tasks', { headers: { 'registry-client': 'page' } })
  assert.equal(answer.status, 200)
  assert.equal(await answer.text(), '{"items":[]}')
  assert.equal(seen.length, 1)
  assert.equal(seen[0].url, '/v1/review-tasks?accessProfile=permit-officer')
  assert.equal(seen[0].headers.authorization, 'Bearer officer.casework')
  assert.equal(seen[0].headers['registry-source-authorization'], undefined)
  assert.equal(seen[0].headers['registry-source-profile'], undefined)
})

async function pairedGateway(t, answer = () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }), { paired = true, deadline, sourceAuthorization = () => bregToken } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-pair-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const seen = []
  const upstream = createServer(async (request, response) => {
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    seen.push({ method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks).toString() })
    const { status, headers, body } = await answer(request)
    response.writeHead(status, headers).end(body)
  })
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => upstream.close(resolve)))
  const routes = routesOf(sourcePairShapes)
  routes.post.push('/v1/review-tasks/{taskId}/release')
  const gateway = await startPreviewGateway({
    origin: null, port: 0, application: 'http://127.0.0.1:1', publicDirectory: root,
    preview: { page: '/', functions: [], actors: { officer: {} } }, actor: 'officer', sourcePairDeadlineMs: deadline,
    products: { review: { origin: 'http://127.0.0.1:' + upstream.address().port, profile: 'permit-officer',
      authorization: () => caseworkToken, allows: compileRoutes(routes),
      ...(paired ? { sourcePair: { profile: 'permit-reviewer', authorization: sourceAuthorization } } : {}) } },
  })
  t.after(() => gateway.close())
  const call = (method, path, { headers = {}, body } = {}) => fetch(gateway.origin + '/registry/review' + path, {
    method, body,
    headers: { origin: gateway.origin, 'registry-client': 'page',
      ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
  })
  return { call, seen, origin: gateway.origin }
}

test('each shape is sent with both credentials and the page\'s own access profile', async t => {
  const { call, seen } = await pairedGateway(t)
  // The shape file says which shapes take Idempotency-Key and If-Match. Others do not pass them on.
  const { shapes } = JSON.parse(await readFile(shapeFile, 'utf8'))
  for (const shape of shapes) {
    const write = shape.jsonBody
    const answer = await call(shape.method, expand(shape.path) + '?accessProfile=permit-supervisor',
      { body: write ? '{"a":1}' : undefined, headers: { 'idempotency-key': 'k1', 'if-match': '"3"', traceparent, 'accept-language': 'en' } })
    const label = shape.method + ' ' + shape.path
    assert.equal(answer.status, 200, label)
    await answer.text()
    const sent = seen.pop()
    assert.equal(sent.method, shape.method, label)
    // The page chooses the access profile, as it does behind the session service.
    assert.equal(sent.url, expand(shape.path) + '?accessProfile=permit-supervisor', label)
    assert.equal(sent.headers.authorization, caseworkToken, label)
    assert.equal(sent.headers['registry-source-authorization'], bregToken, label)
    assert.equal(sent.headers['registry-source-profile'], 'permit-reviewer', label)
    const named = name => shape.headers.includes(name)
    assert.deepEqual([sent.headers['idempotency-key'], sent.headers['if-match'], sent.headers.traceparent, sent.headers['accept-language']],
      [named('idempotency-key') ? 'k1' : undefined, named('if-match') ? '"3"' : undefined, traceparent, 'en'], label)
    assert.equal(sent.body, write ? '{"a":1}' : '', label)
  }
  // Without a query, none is added.
  await (await call('GET', '/v1/review-tasks')).text()
  assert.equal(seen.pop().url, '/v1/review-tasks')
})

test('a shape checks the headers it passes on, as the session service does', async t => {
  const { call, seen } = await pairedGateway(t)
  for (const headers of [{ traceparent: 't' }, { traceparent: traceparent.toUpperCase() }, { 'accept-language': 'a'.repeat(257) },
    { 'content-encoding': 'gzip' }]) {
    assert.equal((await call('GET', '/v1/review-tasks', { headers })).status, 400, JSON.stringify(headers).slice(0, 60))
  }
  // A declared encoding is refused before any body is read.
  assert.equal((await call('PUT', '/v1/review-tasks/' + task + '/draft', { body: '{}', headers: { 'content-encoding': 'gzip' } })).status, 400)
  assert.equal(seen.length, 0)
  // An Accept the page sends is passed on.
  assert.equal((await call('GET', '/v1/review-tasks', { headers: { accept: 'application/problem+json' } })).status, 200)
  assert.equal(seen.pop().headers.accept, 'application/problem+json')
})

// The status a request written as raw header lines gets, so a header can repeat.
function rawStatus(origin, lines) {
  const { host, port } = new URL(origin)
  return new Promise((resolve, reject) => {
    const socket = connect(Number(port), '127.0.0.1', () => {
      // Write without ending: the server answers, then closes as Connection: close asks.
      socket.write(['GET /registry/review/v1/review-tasks HTTP/1.1', 'Host: ' + host, 'Connection: close', ...lines, '', ''].join('\r\n'))
    })
    let text = ''
    socket.on('data', chunk => { text += chunk })
    socket.on('end', () => resolve(Number(text.split(' ')[1])))
    socket.on('error', reject)
  })
}

test('a repeated header the session service reads once is refused before the page rules', async t => {
  const { origin, seen } = await pairedGateway(t)
  assert.equal(await rawStatus(origin, ['Registry-Client: page']), 200)
  // Without an Accept of its own, the call asks for JSON.
  assert.equal(seen.pop().headers.accept, 'application/json')
  for (const [name, value] of [['traceparent', traceparent], ['accept-language', 'en'], ['registry-client', 'page'],
    ['cookie', 'a=1'], ['origin', origin], ['sec-fetch-site', 'same-origin'], ['accept', 'application/json']]) {
    const lines = ['Registry-Client: page', name + ': ' + value, name + ': ' + value]
    assert.equal(await rawStatus(origin, lines), 400, name)
  }
  assert.equal(seen.length, 0)
})

test('a JSON body takes the same content types as the session service', async t => {
  const { call, seen } = await pairedGateway(t)
  const draft = '/v1/review-tasks/' + task + '/draft'
  for (const type of ['application/json', 'Application/JSON', 'application/json; charset=utf-8', 'application/json;charset=UTF-8',
    'application/json ; charset=utf-8']) {
    assert.equal((await call('PUT', draft, { body: '{}', headers: { 'content-type': type } })).status, 200, type)
    seen.pop()
  }
  for (const type of ['application/json; charset=latin1', 'application/json; charset=utf-8; x=1', 'application/problem+json', 'text/json']) {
    assert.equal((await call('PUT', draft, { body: '{}', headers: { 'content-type': type } })).status, 415, type)
  }
  assert.equal(seen.length, 0)
})

test('a Casework route outside the shapes keeps the pinned profile and gets no source credential', async t => {
  const { call, seen } = await pairedGateway(t)
  assert.equal((await call('POST', '/v1/review-tasks/' + task + '/release', { body: '{}' })).status, 200)
  const sent = seen.pop()
  assert.equal(sent.url, '/v1/review-tasks/' + task + '/release?accessProfile=permit-officer')
  assert.equal(sent.headers['registry-source-authorization'], undefined)
  assert.equal(sent.headers['registry-source-profile'], undefined)
  // An upper-case task ID on a route outside the shapes takes the same way.
  assert.equal((await call('POST', '/v1/review-tasks/' + task.toUpperCase() + '/release', { body: '{}' })).status, 200)
  assert.equal(seen.pop().headers['registry-source-authorization'], undefined)
})

test('the page cannot send a source credential, a source profile or an authorization', async t => {
  const { call, seen } = await pairedGateway(t)
  for (const headers of [{ 'Registry-Source-Authorization': 'Bearer page' }, { 'registry-source-profile': 'other' },
    { authorization: 'Bearer page' }]) {
    assert.equal((await call('GET', '/v1/review-tasks', { headers })).status, 403, JSON.stringify(headers))
  }
  // The source headers are refused on any other route as well.
  assert.equal((await call('POST', '/v1/review-tasks/' + task + '/release',
    { body: '{}', headers: { 'registry-source-profile': 'other' } })).status, 403)
  assert.equal(seen.length, 0)
})

test('every write needs the page origin, and reads keep the page rules', async t => {
  const { call, seen, origin } = await pairedGateway(t)
  const draft = '/v1/review-tasks/' + task + '/draft'
  for (const [method, body] of [['PUT', '{}'], ['DELETE', undefined], ['POST', undefined]]) {
    const path = method === 'POST' ? '/v1/review-tasks/' + task + '/claim' : draft
    assert.equal((await call(method, path, { body, headers: { origin: 'http://127.0.0.1:1' } })).status, 403, method)
  }
  const bare = await fetch(origin + '/registry/review' + draft, { method: 'DELETE', headers: { 'registry-client': 'page' } })
  assert.equal(bare.status, 403)
  assert.equal((await call('GET', '/v1/review-tasks', { headers: { 'registry-client': 'other' } })).status, 403)
  assert.equal((await call('GET', '/v1/review-tasks', { headers: { 'sec-fetch-site': 'cross-site' } })).status, 403)
  assert.equal(seen.length, 0)
})

test('a shape takes only its own query names within the size bounds', async t => {
  const { call, seen } = await pairedGateway(t)
  for (const query of ['other=1', 'limit=1&limit=2', '%6Cimit=1', 'cursor=' + 'a'.repeat(513), 'limit=1&&cursor=2',
    Array.from({ length: 5 }, (_, index) => ['queue', 'reference', 'marker', 'subjectId', 'cursor'][index] + '=' + 'a'.repeat(450)).join('&')]) {
    assert.equal((await call('GET', '/v1/review-tasks?' + query)).status, 400, query.slice(0, 40))
  }
  assert.equal(seen.length, 0)
  assert.equal((await call('GET', '/v1/review-tasks?')).status, 200)
  assert.equal(seen.pop().url, '/v1/review-tasks')
  assert.equal((await call('GET', '/v1/review-tasks?limit=5&cursor=a%2Bb')).status, 200)
  assert.equal(seen.pop().url, '/v1/review-tasks?limit=5&cursor=a%2Bb')
})

test('a shape\'s body follows its jsonBody: JSON and bounded, or none at all', async t => {
  const { call, seen } = await pairedGateway(t)
  const draft = '/v1/review-tasks/' + task + '/draft'
  const claim = '/v1/review-tasks/' + task + '/claim'
  // A claim takes no body and names no content type, as the claim helper sends it.
  assert.equal((await call('POST', claim)).status, 200)
  assert.equal(seen.pop().body, '')
  assert.equal((await call('DELETE', draft)).status, 200)
  assert.equal(seen.pop().body, '')
  assert.equal((await call('POST', claim, { body: '{}' })).status, 400)
  assert.equal((await call('POST', '/v1/review-tasks/' + task + '/decisions')).status, 415)
  assert.equal((await call('PUT', draft, { body: '{}', headers: { 'content-type': 'text/plain' } })).status, 415)
  assert.equal((await call('PUT', draft, { body: '{}', headers: { 'content-type': 'application/json; charset=utf-8' } })).status, 200)
  seen.pop()
  assert.equal((await call('DELETE', draft, { body: '{}' })).status, 400)
  assert.equal((await call('PUT', draft, { body: '{"a":"' + 'a'.repeat(256 * 1024) + '"}' })).status, 413)
  assert.equal(seen.length, 0)
})

test('a shape\'s answer passes only JSON and its allowed headers, with the sender\'s security headers', async t => {
  let next
  const { call } = await pairedGateway(t, () => next)
  next = { status: 409, body: '{"code":"casework.stale"}', headers: { 'content-type': 'application/problem+json', etag: '"4"',
    'retry-after': '1', 'content-language': 'en', 'registry-posture': 'development', 'set-cookie': 'a=b', 'x-other': '1',
    'registry-session-answer': '1' } }
  const answer = await call('GET', '/v1/review-tasks')
  assert.equal(answer.status, 409)
  assert.equal(await answer.text(), '{"code":"casework.stale"}')
  const headers = Object.fromEntries([...answer.headers].filter(([name]) => !['date', 'connection', 'keep-alive', 'transfer-encoding', 'content-length'].includes(name)))
  assert.deepEqual(headers, { ...security, 'content-type': 'application/problem+json', etag: '"4"', 'retry-after': '1',
    'content-language': 'en', 'registry-posture': 'development' })
  next = { status: 204, headers: {}, body: '' }
  assert.equal((await call('DELETE', '/v1/review-tasks/' + task + '/draft')).status, 204)
  for (const [label, refused] of [
    ['html', { status: 200, headers: { 'content-type': 'text/html' }, body: '<p>' }],
    ['no type', { status: 200, headers: {}, body: '{}' }],
    ['redirect', { status: 302, headers: { location: 'http://127.0.0.1:1/' }, body: '' }],
    ['casework token echo', { status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ a: caseworkToken.slice(7) }) }],
    ['source token echo', { status: 200, headers: { 'content-type': 'application/json', 'x-echo': bregToken.slice(7) }, body: '{}' }],
  ]) {
    next = refused
    const failed = await call('GET', '/v1/review-tasks')
    assert.equal(failed.status, 502, label)
    assert.equal(failed.headers.get('content-security-policy'), security['content-security-policy'], label)
    assert.equal(failed.headers.get('set-cookie'), null, label)
    await failed.text()
  }
})

const sessionType = 'https://id.registrystack.org/problems/registry-platform/session/'
const functionType = 'https://id.registrystack.org/problems/registry-platform/function/'

async function assertPreviewFailure(response, status, suffix, outcomeUnknown) {
  assert.equal(response.status, status)
  assert.equal(response.headers.get('registry-session-answer'), '1')
  assert.equal(response.headers.get('content-type'), 'application/problem+json')
  assert.equal(response.headers.get('content-security-policy'), security['content-security-policy'])
  const callId = response.headers.get('registry-call-id')
  assert.match(callId ?? '', /^[0-9a-f]{32}$/u)
  const { type, code, status: bodyStatus, traceId, outcomeUnknown: unknown } = await response.json()
  assert.deepEqual([type, code, bodyStatus, traceId, unknown],
    [functionType + suffix, 'function.' + suffix, status, callId, outcomeUnknown])
}

test('the preview marks its own source-pair refusals and failures', async t => {
  const { call } = await pairedGateway(t, () => ({ status: 200, headers: { 'content-type': 'text/html' }, body: '<p>' }))
  for (const [label, answer, status, kind] of [
    ['malformed', () => call('GET', '/v1/review-tasks', { headers: { traceparent: 't' } }), 400, 'refused'],
    ['credential', () => call('GET', '/v1/review-tasks', { headers: { authorization: 'Bearer page' } }), 403, 'refused'],
    ['not JSON', () => call('PUT', '/v1/review-tasks/' + task + '/draft', { body: '{}', headers: { 'content-type': 'text/plain' } }), 415, 'refused'],
  ]) {
    const response = await answer()
    assert.equal(response.status, status, label)
    assert.equal(response.headers.get('content-type'), 'application/problem+json', label)
    assert.equal(response.headers.get('registry-session-answer'), '1', label)
    assert.deepEqual([response.headers.get('cache-control'), response.headers.get('x-content-type-options'),
      response.headers.get('content-security-policy')], [security['cache-control'], security['x-content-type-options'],
      security['content-security-policy']], label)
    const problem = await response.json()
    assert.deepEqual([problem.type, problem.status, problem.code], [sessionType + kind, status, 'session.' + kind], label)
  }
  await assertPreviewFailure(await call('GET', '/v1/review-tasks'), 502, 'upstream-failed', true)
})

test('a page client keeps the preview problem and whether a write may have landed', async t => {
  const malformed = () => ({ status: 200, headers: { 'content-type': 'text/html' }, body: '<p>' })
  const slow = () => sleep(600).then(() => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }))
  for (const [answer, options, status, code, unknown] of [
    [malformed, {}, 502, 'function.upstream-failed', true],
    [slow, { deadline: 300 }, 504, 'function.timeout', true],
    [undefined, { deadline: 300, sourceAuthorization: () => sleep(600).then(() => bregToken) }, 504, 'function.timeout', false],
  ]) {
    const { origin, seen } = await pairedGateway(t, answer, options)
    const transport = new Transport({ baseUrl: origin + '/registry/review' })
    const error = await transport.call({ method: 'PUT', path: '/v1/review-tasks/' + task + '/draft',
      mutating: true, requestMediaType: 'application/json', responses: { 200: [{ mediaType: 'application/json', mode: 'json' }] } },
    { body: {}, headers: { origin } }).then(() => assert.fail('expected a failure'), caught => caught)
    assert.ok(error instanceof RegistryError, String(error))
    assert.deepEqual([error.kind, error.reason, error.status, error.code, error.outcomeUnknown],
      ['unreachable', 'status', status, code, unknown])
    assert.equal(seen.length, unknown ? 1 : 0)
  }
})

// The token's characters written as JSON escapes, so the raw bytes do not contain it.
const escaped = (text, hex = digits => digits) => [...text]
  .map((character, index) => index % 2 ? '\\u' + hex(character.charCodeAt(0).toString(16).padStart(4, '0')) : character).join('')

test('a token written with JSON escapes in a peer answer is still an echo', async t => {
  let next
  const { call } = await pairedGateway(t, () => next)
  for (const [label, body] of [
    ['escaped value', '{"a":"' + escaped(caseworkToken.slice(7)) + '"}'],
    ['escaped property name', '{"' + escaped(bregToken.slice(7)) + '":1}'],
    ['escaped upper-case hex', '{"a":"' + escaped(bregToken.slice(7), digits => digits.toUpperCase()) + '"}'],
  ]) {
    next = { status: 200, headers: { 'content-type': 'application/json' }, body }
    const answer = await call('GET', '/v1/review-tasks')
    assert.equal(answer.status, 502, label)
    assert.equal((await answer.json()).code, 'function.upstream-failed', label)
  }
  // An escaped backslash before a u is not an escape.
  next = { status: 200, headers: { 'content-type': 'application/json' }, body: '{"a":"\\\\u006f"}' }
  assert.equal((await call('GET', '/v1/review-tasks')).status, 200)
})

test('an empty Casework answer passes at its own status, with one well-formed traceparent', async t => {
  let next
  const { call } = await pairedGateway(t, () => next)
  const draft = '/v1/review-tasks/' + task + '/draft'
  for (const [label, status, headers] of [
    ['empty 404 without a content type', 404, { traceparent }],
    ['empty 409 with JSON', 409, { 'content-type': 'application/json', traceparent }],
    ['empty 200 with problem JSON', 200, { 'content-type': 'Application/Problem+JSON; charset=utf-8', traceparent }],
    ['empty 204', 204, { traceparent }],
  ]) {
    next = { status, headers, body: '' }
    const answer = await call('GET', draft)
    assert.equal(answer.status, status, label)
    assert.equal(await answer.text(), '', label)
    assert.equal(answer.headers.get('traceparent'), traceparent, label)
    assert.equal(answer.headers.get('registry-session-answer'), null, label)
    assert.equal(answer.headers.get('content-security-policy'), security['content-security-policy'], label)
  }
  // A repeated or malformed trace context is dropped, and the answer still passes.
  const other = '00-1af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01'
  for (const [label, value] of [['repeated', [traceparent, other]], ['zero trace id', '00-' + '0'.repeat(32) + '-b7ad6b7169203331-01'],
    ['zero parent id', '00-0af7651916cd43dd8448eb211c80319c-' + '0'.repeat(16) + '-01'], ['other version', '01' + traceparent.slice(2)],
    ['upper case', traceparent.toUpperCase()]]) {
    next = { status: 404, headers: { traceparent: value }, body: '' }
    const answer = await call('GET', draft)
    assert.equal(answer.status, 404, label)
    assert.equal(answer.headers.get('traceparent'), null, label)
  }
  // Each passed header passes with every value it has.
  next = { status: 200, headers: { 'content-type': 'application/json', 'content-language': ['en', 'fr'] }, body: '{}' }
  assert.equal((await call('GET', draft)).headers.get('content-language'), 'en, fr')
})

test('an answer with another or a repeated content type, or any encoding, is not passed on', async t => {
  let next
  const { call } = await pairedGateway(t, () => next)
  for (const [label, headers, body] of [
    ['empty with text', { 'content-type': 'text/plain' }, ''],
    ['empty with two types', { 'content-type': ['application/json', 'application/json'] }, ''],
    ['body without a type', {}, '{}'],
    ['identity encoding', { 'content-type': 'application/json', 'content-encoding': 'identity' }, '{}'],
    ['empty with an encoding', { 'content-encoding': 'gzip' }, ''],
  ]) {
    next = { status: 404, headers, body }
    const answer = await call('GET', '/v1/review-tasks')
    assert.equal(answer.status, 502, label)
    assert.equal((await answer.json()).code, 'function.upstream-failed', label)
  }
})

test('the draft helper reads Casework\'s empty no-draft answer through the preview as no draft', async t => {
  const { origin } = await pairedGateway(t, () => ({ status: 404, headers: { traceparent }, body: '' }))
  const reviews = caseworkCommands(new Casework(new Transport({ baseUrl: origin + '/registry/review' })))
  assert.equal(await reviews.draft(task), null)
})

test('a shape has one address: HEAD on a read shape and other identifier spellings are refused, and nothing is sent', async t => {
  const { call, seen } = await pairedGateway(t)
  const refused = async (method, path, options, label) => {
    const answer = await call(method, path, options)
    assert.equal(answer.status, 403, label)
    assert.equal(answer.headers.get('registry-session-answer'), '1', label)
    if (method !== 'HEAD') assert.equal((await answer.json()).code, 'session.refused', label)
  }
  for (const path of ['/v1/review-tasks', '/v1/review-tasks/supervision', '/v1/review-tasks/' + task, '/v1/review-requests/' + task + '/history']) {
    await refused('HEAD', path, {}, 'HEAD ' + path)
  }
  const hex = task.replaceAll('-', '')
  // Only the first hyphen percent-encoded.
  const oneEncodedHyphen = task.slice(0, 8) + '%2D' + task.slice(9)
  assert.equal(oneEncodedHyphen.split('%2D').length, 2)
  assert.equal(task[8], '-')
  for (const [label, id] of [
    ['upper case', task.toUpperCase()], ['one upper-case digit', task.slice(0, -1) + 'A'], ['unhyphenated', hex],
    ['unhyphenated upper case', hex.toUpperCase()], ['braced', '{' + task + '}'], ['urn', 'urn:uuid:' + task],
    ['upper-case urn', 'URN:UUID:' + task], ['percent-encoded hyphen', oneEncodedHyphen],
    ['percent-encoded digit', '%30' + task.slice(1)],
  ]) {
    await refused('GET', '/v1/review-tasks/' + id, {}, 'GET ' + label)
    await refused('HEAD', '/v1/review-tasks/' + id + '/context', {}, 'HEAD ' + label)
    await refused('PUT', '/v1/review-tasks/' + id + '/draft', { body: '{}' }, 'PUT ' + label)
    await refused('GET', '/v1/review-requests/' + id + '/clocks', {}, 'request ' + label)
  }
  // Every segment is percent-decoded, literal ones too, in either hex case,
  // and a brace may be encoded.
  for (const path of ['/v1/review%2Dtasks/' + task, '/v1/review%2dtasks/' + task, '/v1/%72eview-tasks/supervision',
    '/v1/review-tasks/%7B' + task + '%7D', '/v1/review-tasks/%7b' + task.toUpperCase() + '%7d/context',
    '/v1/review-tasks/%30%30' + task.slice(2, -1) + '%61']) {
    await refused('GET', path, {}, 'GET ' + path)
  }
  assert.equal(seen.length, 0)
  // A near miss that names no operation takes the ordinary route.
  for (const [method, path] of [['GET', '/v1/review-tasks/' + task.toUpperCase() + '/elsewhere'], ['HEAD', '/v1/review-tasks/' + task + '/release'],
    ['GET', '/v1/review-tasks/' + task.slice(1)], ['DELETE', '/v1/review-tasks/' + task.toUpperCase()],
    ['GET', '/v1/review-tasks/' + task + '/'], ['GET', '/v1/review-tasks/' + task + '/draft/extra'], ['GET', '/v1/review-tasks/not-a-task'],
    ['GET', '/v1/review-tasks/{' + hex + '}'], ['GET', '/v1/review-tasks/urn:uuid:' + hex], ['GET', '/v1/review-tasks/%zz' + task.slice(1)],
    ['GET', '/v1/review-tasks/%FF' + task.slice(1)]]) {
    const answer = await call(method, path)
    assert.equal(answer.headers.get('registry-session-answer'), null, method + ' ' + path)
  }
})

test('without a source pair, the draft helper reads Casework\'s empty no-draft answer as no draft, and only one well-formed traceparent passes', async t => {
  let next = { status: 404, headers: { traceparent }, body: '' }
  const { origin, call } = await pairedGateway(t, () => next, { paired: false })
  const reviews = caseworkCommands(new Casework(new Transport({ baseUrl: origin + '/registry/review' })))
  assert.equal(await reviews.draft(task), null)
  const draft = '/v1/review-tasks/' + task + '/draft'
  assert.equal((await call('GET', draft)).headers.get('traceparent'), traceparent)
  for (const value of [[traceparent, traceparent], '00-' + '0'.repeat(32) + '-b7ad6b7169203331-01', traceparent.toUpperCase()]) {
    next = { status: 404, headers: { traceparent: value }, body: '' }
    assert.equal((await call('GET', draft)).headers.get('traceparent'), null, String(value))
  }
})

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

// The answer to a draft save whose body arrives in part and then stops.
function stalledUpload(origin) {
  const { host, port } = new URL(origin)
  return new Promise((resolve, reject) => {
    const socket = connect(Number(port), '127.0.0.1', () => {
      socket.write(['PUT /registry/review/v1/review-tasks/' + task + '/draft HTTP/1.1', 'Host: ' + host, 'Connection: close',
        'Origin: ' + origin, 'Registry-Client: page', 'Content-Type: application/json', 'Content-Length: 20', '', '{"body":'].join('\r\n'))
    })
    let text = ''
    socket.on('data', chunk => { text += chunk })
    socket.on('end', () => resolve(text))
    socket.on('error', reject)
  })
}

test('one deadline from the request\'s arrival covers the upload and credential reads, and passing it sends nothing', async t => {
  const timedOut = (text, label) => {
    assert.match(text, /^HTTP\/1\.1 504 /u, label)
    assert.match(text, /registry-session-answer: 1/iu, label)
    assert.match(text, /"code":"function\.timeout"/u, label)
    assert.match(text, /"outcomeUnknown":false/u, label)
  }
  const stalled = await pairedGateway(t, undefined, { deadline: 300 })
  const started = Date.now()
  timedOut(await stalledUpload(stalled.origin), 'upload')
  assert.ok(Date.now() - started < 2000)
  assert.equal(stalled.seen.length, 0)
  // A credential that takes longer than the time left.
  const slow = await pairedGateway(t, undefined, { deadline: 300, sourceAuthorization: () => sleep(600).then(() => bregToken) })
  const answer = await slow.call('GET', '/v1/review-tasks')
  await assertPreviewFailure(answer, 504, 'timeout', false)
  await sleep(400)
  assert.equal(slow.seen.length, 0)
})

test('Casework answering after the deadline is an upstream timeout', async t => {
  const { call } = await pairedGateway(t, () => sleep(600).then(() => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{}' })),
    { deadline: 300 })
  const started = Date.now()
  const answer = await call('GET', '/v1/review-tasks')
  await assertPreviewFailure(answer, 504, 'timeout', true)
  assert.ok(Date.now() - started < 550)
})

test('a credential the preview cannot read is a marked unavailable answer the page recognises, and nothing is sent', async t => {
  const missing = join(tmpdir(), 'registry-preview-missing-' + process.pid, 'source.authorization')
  const { origin, call, seen } = await pairedGateway(t, undefined, { sourceAuthorization: () => readAuthorization(missing) })
  const answer = await call('GET', '/v1/review-tasks')
  assert.equal(answer.status, 503)
  assert.equal(answer.headers.get('registry-session-answer'), '1')
  assert.deepEqual(await answer.json(), { type: 'https://id.registrystack.org/problems/registry-platform/session/unavailable',
    title: 'Session service unavailable', status: 503, code: 'session.unavailable' })
  const error = await new Transport({ baseUrl: origin + '/registry/review' })
    .call({ method: 'GET', path: '/v1/review-tasks', responses: { 200: [{ mediaType: 'application/json', mode: 'json' }] } })
    .then(() => assert.fail('expected a failure'), caught => caught)
  assert.ok(error instanceof RegistryError)
  assert.deepEqual([error.kind, error.status, error.code, error.outcomeUnknown], ['unreachable', 503, 'session.unavailable', false])
  assert.equal(seen.length, 0)
})

test('both credentials are read before any upload byte, and read again just before the call is sent', async t => {
  const missing = join(tmpdir(), 'registry-preview-missing-' + process.pid, 'source.authorization')
  const unreadable = await pairedGateway(t, undefined, { deadline: 3000, sourceAuthorization: () => readAuthorization(missing) })
  const started = Date.now()
  const text = await stalledUpload(unreadable.origin)
  assert.match(text, /^HTTP\/1\.1 503 /u)
  assert.match(text, /"code":"session\.unavailable"/u)
  assert.ok(Date.now() - started < 1500, 'answered before the deadline')
  assert.equal(unreadable.seen.length, 0)
  // A credential replaced during the upload: the call carries the one read last.
  let reads = 0
  const { call, seen } = await pairedGateway(t, undefined, { sourceAuthorization: () => (reads += 1) === 1 ? bregToken : bregToken + '-renewed' })
  assert.equal((await call('PUT', '/v1/review-tasks/' + task + '/draft', { body: '{}' })).status, 200)
  assert.equal(reads, 2)
  assert.equal(seen.pop().headers['registry-source-authorization'], bregToken + '-renewed')
})

test('a credential read that resumes after the deadline sends nothing, even before the timer has fired', async t => {
  const hold = ms => { const until = Date.now() + ms; while (Date.now() < until) { /* the process is descheduled */ } }
  // A read that succeeds late, and one that fails late: both are past the deadline.
  for (const [label, read] of [['succeeds', () => { hold(300); return bregToken }],
    ['fails', () => { hold(300); return Promise.reject(new Error('The credential file cannot be read.')) }]]) {
    const { call, seen } = await pairedGateway(t, undefined, { deadline: 200, sourceAuthorization: read })
    const answer = await call('GET', '/v1/review-tasks')
    await assertPreviewFailure(answer, 504, 'timeout', false)
    assert.equal(seen.length, 0, label)
  }
})
