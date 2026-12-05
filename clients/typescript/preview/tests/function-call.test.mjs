import { strict as assert } from 'node:assert'
import { createServer } from 'node:http'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { functionCallHeaders as clientCallHeaders } from '../../core.ts'
import { createCallPasses, functionCallHeaders, startCallListener } from '../call-pass.mjs'
import { compileRoutes, startPreviewGateway } from '../gateway.mjs'
import { functionHostAuthorizer, maxRequestBodySize, startFunctionHost } from '../host.mjs'

// A function the gateway admits gets a call pass, never the actor's token. It
// reaches its declared products on the run's internal listener with that pass,
// and the gateway swaps it for the actor's own credential for each product.

const hostKey = 'synthetic-function-host-key-0123456789abcdefghij'
// A credential shaped as a token, so the gateway can name the person's subject.
const officerToken = 'Bearer ' + [{ alg: 'none' }, { sub: 'officer-subject' }, 'signature']
  .map(part => typeof part === 'string' ? part : Buffer.from(JSON.stringify(part)).toString('base64url')).join('.')

async function listen(t, handle) {
  const server = createServer(handle)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  return 'http://127.0.0.1:' + server.address().port
}

// One product upstream that records each call and answers with JSON.
async function product(t, answer = () => ({ status: 200, body: '{}' })) {
  const seen = []
  const origin = await listen(t, async (request, response) => {
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    const call = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks).toString() }
    seen.push(call)
    const { status, body, headers = {} } = await answer(call)
    response.writeHead(status, { 'content-type': 'application/json', ...headers }).end(body)
  })
  return { origin, seen }
}

// A run with one officer gateway, its function host and the internal listener.
async function functionRun(t, { handlers, products, functionProducts, functionTimeoutMs }) {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-call-pass-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const logs = []
  const log = message => logs.push(message)
  const passes = createCallPasses()
  const internal = await startCallListener({ passes, log })
  t.after(() => internal.close())
  const host = await startFunctionHost(new Map(Object.entries(handlers)), {
    authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), log,
  })
  t.after(() => host.close())
  const gateway = await startPreviewGateway({
    origin: null, port: 0, application: host.origin, functionKey: hostKey, publicDirectory: root,
    preview: { page: '/', functions: Object.keys(handlers), actors: { officer: {} } },
    actor: 'officer', products, passes, functionProducts, functionTimeoutMs, log,
  })
  t.after(() => gateway.close())
  const page = (path, { method = 'POST', headers = {}, body } = {}) => fetch(gateway.origin + path, {
    method, body, headers: { origin: gateway.origin, 'registry-client': 'page', ...headers },
  })
  const internalCall = (pass, path, init = {}) => fetch(internal.origin + path, {
    ...init, headers: { ...(pass === undefined ? {} : { authorization: 'Bearer ' + pass }), ...init.headers },
  })
  return { gateway, internal, host, page, internalCall, logs }
}

const officerProducts = (bregOrigin, caseworkOrigin, extra = {}) => ({
  permits: { origin: bregOrigin, profile: 'permit-reader', authorization: () => officerToken, allows: compileRoutes({}) },
  casework: { origin: caseworkOrigin, profile: 'permit-officer', authorization: () => 'Bearer officer.casework',
    allows: compileRoutes({}), ...extra },
})

test('the preview names the call headers as the client package does', () => {
  assert.deepEqual({ ...functionCallHeaders }, { ...clientCallHeaders })
  assert.equal(functionCallHeaders.pass, 'registry-call-pass')
})

test('a function declaring two products calls both through its pass', async t => {
  const breg = await product(t, () => ({ status: 200, body: '{"items":[]}' }))
  const casework = await product(t, () => ({ status: 200, body: '{"items":[],"nextCursor":null}' }))
  const received = []
  const { page, internal, logs } = await functionRun(t, {
    handlers: {
      'list-queue': async request => {
        received.push(Object.fromEntries(request.headers))
        const pass = request.headers.get(functionCallHeaders.pass)
        const call = path => fetch(internal.origin + path, { headers: { authorization: 'Bearer ' + pass } })
        const answers = await Promise.all([
          call('/registry/permits/v1/records/permit-applications'),
          call('/registry/casework/v1/review-results?limit=5'),
        ])
        return Response.json({ statuses: answers.map(answer => answer.status), bodies: await Promise.all(answers.map(a => a.json())) })
      },
    },
    products: officerProducts(breg.origin, casework.origin),
    functionProducts: { 'list-queue': ['permits', 'casework'] },
  })
  const answer = await page('/api/functions/list-queue', { headers: { cookie: 'session=browser', authorization: 'Bearer browser.value' } })
  assert.equal(answer.status, 200)
  assert.deepEqual(await answer.json(), { statuses: [200, 200], bodies: [{ items: [] }, { items: [], nextCursor: null }] })
  // Each product saw the actor's own credential and pinned profile, never the pass.
  assert.deepEqual(breg.seen.map(call => [call.url, call.headers.authorization]), [
    ['/v1/records/permit-applications?accessProfile=permit-reader', officerToken],
  ])
  assert.deepEqual(casework.seen.map(call => [call.url, call.headers.authorization]), [
    ['/v1/review-results?limit=5&accessProfile=permit-officer', 'Bearer officer.casework'],
  ])
  // The function host got the pass and the call's own headers, and no credential.
  const [headers] = received
  assert.match(headers[functionCallHeaders.pass], /^[A-Za-z0-9_-]{43}$/u)
  assert.match(headers[functionCallHeaders.id], /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u)
  assert.equal(headers[functionCallHeaders.caller], 'page')
  assert.equal(headers[functionCallHeaders.principal], 'officer-subject')
  for (const name of ['authorization', 'cookie', 'x-registry-preview-function']) assert.equal(headers[name], undefined, name)
  assert.deepEqual(logs, [])
})

test('a pass is refused after the call, past its deadline, for an undeclared product and on the public listener', async t => {
  const breg = await product(t)
  const casework = await product(t)
  const passes = []
  const outcomes = []
  let lateDone
  const late = new Promise(resolve => { lateDone = resolve })
  const run = await functionRun(t, {
    handlers: {
      probe: async request => {
        const pass = request.headers.get(functionCallHeaders.pass)
        passes.push(pass)
        const status = async (url, headers) => (await fetch(url, { headers })).status
        const bearer = { authorization: 'Bearer ' + pass }
        outcomes.push(
          ['declared', await status(run.internal.origin + '/registry/permits/v1/records/permit-applications', bearer)],
          ['undeclared', await status(run.internal.origin + '/registry/casework/v1/review-results', bearer)],
          ['unknown product', await status(run.internal.origin + '/registry/elsewhere/v1/records', bearer)],
          ['outside the products', await status(run.internal.origin + '/v1/records/permit-applications', bearer)],
          ['public as bearer', await status(run.gateway.origin + '/registry/permits/v1/records/permit-applications', bearer)],
          ['public as call header', await status(run.gateway.origin + '/registry/permits/v1/records/permit-applications', {
            'registry-client': 'page', [functionCallHeaders.pass]: pass,
          })],
        )
        return new Response(null, { status: 204 })
      },
      slow: async request => {
        const pass = request.headers.get(functionCallHeaders.pass)
        passes.push(pass)
        await delay(450)
        const answer = await fetch(run.internal.origin + '/registry/permits/v1/records/permit-applications',
          { headers: { authorization: 'Bearer ' + pass } })
        lateDone([answer.status, await answer.text()])
        return new Response(null, { status: 204 })
      },
    },
    products: officerProducts(breg.origin, casework.origin),
    functionProducts: { probe: ['permits'], slow: ['permits'] },
    functionTimeoutMs: 300,
  })
  assert.equal((await run.page('/api/functions/probe')).status, 204)
  assert.deepEqual(outcomes, [
    ['declared', 200], ['undeclared', 403], ['unknown product', 403], ['outside the products', 403],
    ['public as bearer', 403], ['public as call header', 403],
  ])
  // The pass ends when the call answers.
  const ended = await run.internalCall(passes[0], '/registry/permits/v1/records/permit-applications')
  assert.equal(ended.status, 401)
  assert.equal(await ended.text(), '')
  for (const authorization of [undefined, 'Bearer', 'Bearer ' + passes[0] + 'x', 'Basic ' + passes[0]]) {
    const answer = await fetch(run.internal.origin + '/registry/permits/v1/records/permit-applications',
      { headers: authorization === undefined ? {} : { authorization } })
    assert.equal(answer.status, 401, String(authorization))
  }
  // Past its deadline the call answers as timed out, and the pass no longer works.
  const timedOut = await run.page('/api/functions/slow')
  assert.equal(timedOut.status, 504)
  assert.deepEqual(await late, [401, ''])
  assert.equal(breg.seen.length, 1, 'only the declared call within the deadline reached the product')
  assert.equal(casework.seen.length, 0)
  // Logs name the function and its call, and never a pass.
  assert.ok(run.logs.some(line => /^Function probe call [0-9a-f-]{36}: a call to casework was refused\.$/u.test(line)), run.logs.join('\n'))
  assert.ok(run.logs.some(line => /^Function slow call [0-9a-f-]{36} did not answer in time\.$/u.test(line)), run.logs.join('\n'))
  for (const pass of passes) assert.ok(!run.logs.some(line => line.includes(pass)))
})

test('a function call takes any method, subpaths and queries, with bodies up to 1 MiB', async t => {
  const seen = []
  const { page } = await functionRun(t, {
    handlers: {
      echo: async request => {
        const url = new URL(request.url)
        const body = new Uint8Array(await request.arrayBuffer())
        seen.push([request.method, url.pathname, url.search, body.length])
        return Response.json({ method: request.method }, { status: 201, headers: { location: '/items/42', 'x-other': 'dropped' } })
      },
    },
    products: officerProducts('http://127.0.0.1:9', 'http://127.0.0.1:9'),
    functionProducts: {},
  })
  assert.equal(maxRequestBodySize, 1024 * 1024)
  const put = await page('/api/functions/echo/items/42?draft=true', { method: 'PUT', body: 'a'.repeat(maxRequestBodySize) })
  assert.equal(put.status, 201)
  assert.equal(put.headers.get('location'), '/items/42')
  assert.equal(put.headers.get('x-other'), null)
  assert.deepEqual(await put.json(), { method: 'PUT' })
  for (const method of ['GET', 'DELETE', 'PATCH']) {
    const answer = await page('/api/functions/echo?view=summary', { method, body: method === 'PATCH' ? '{}' : undefined })
    assert.equal(answer.status, 201, method)
  }
  assert.equal((await page('/api/functions/echo', { body: 'a'.repeat(maxRequestBodySize + 1) })).status, 413)
  assert.equal((await page('/api/functions/other')).status, 404)
  assert.deepEqual(seen, [
    ['PUT', '/functions/echo/items/42', '?draft=true', maxRequestBodySize],
    ['GET', '/functions/echo', '?view=summary', 0],
    ['DELETE', '/functions/echo', '?view=summary', 0],
    ['PATCH', '/functions/echo', '?view=summary', 2],
  ])
})

test('a review call with a pass goes through the sender, and the sender limit answers busy', async t => {
  let release
  const held = new Promise(resolve => { release = resolve })
  let arrived = 0
  let allArrived
  const eightArrived = new Promise(resolve => { allArrived = resolve })
  const casework = await product(t, async call => {
    if (call.url.startsWith('/v1/review-tasks?')) {
      arrived += 1
      if (arrived === 8) allArrived()
      await held
    }
    return { status: 200, body: '{"items":[],"nextCursor":null}' }
  })
  const answers = []
  const run = await functionRun(t, {
    handlers: {
      reviews: async request => {
        const pass = request.headers.get(functionCallHeaders.pass)
        const list = () => fetch(run.internal.origin + '/registry/casework/v1/review-tasks?accessProfile=permit-supervisor',
          { headers: { authorization: 'Bearer ' + pass } })
        const first = Array.from({ length: 8 }, list)
        await eightArrived
        const ninth = await list()
        answers.push([ninth.status, ninth.headers.get('retry-after'), ninth.headers.get('registry-session-answer'), await ninth.json()])
        release()
        answers.push(...(await Promise.all(first)).map(answer => answer.status))
        return new Response(null, { status: 204 })
      },
    },
    products: officerProducts('http://127.0.0.1:9', casework.origin, {
      sourcePair: { profile: 'permit-reviewer', authorization: () => 'Bearer officer.breg' },
    }),
    functionProducts: { reviews: ['casework'] },
  })
  assert.equal((await run.page('/api/functions/reviews')).status, 204)
  assert.deepEqual(answers, [
    [503, '1', '1', { type: 'https://id.registrystack.org/problems/registry-platform/session/busy', title: 'Busy', status: 503, code: 'session.busy' }],
    200, 200, 200, 200, 200, 200, 200, 200,
  ])
  // Each review call carried both of the actor's credentials and the page's own query.
  assert.equal(casework.seen.length, 8)
  for (const call of casework.seen) {
    assert.equal(call.url, '/v1/review-tasks?accessProfile=permit-supervisor')
    assert.equal(call.headers.authorization, 'Bearer officer.casework')
    assert.equal(call.headers['registry-source-authorization'], 'Bearer officer.breg')
    assert.equal(call.headers['registry-source-profile'], 'permit-reviewer')
  }
})

test('a Coordinator call to the function host carries no pass and names its own caller', async t => {
  const seen = []
  const host = await startFunctionHost(new Map([['publish', request => {
    seen.push(Object.fromEntries(request.headers))
    return new Response(null, { status: 204 })
  }]]), { authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(['publish']), log: () => {} })
  t.after(() => host.close())
  const answer = await fetch(host.origin + '/functions/publish/sub', {
    method: 'DELETE',
    headers: { authorization: 'Bearer ' + hostKey, [functionCallHeaders.pass]: 'forged', [functionCallHeaders.caller]: 'page',
      [functionCallHeaders.principal]: 'forged', [functionCallHeaders.id]: 'forged' },
  })
  assert.equal(answer.status, 204)
  const [headers] = seen
  assert.equal(headers.authorization, undefined)
  assert.equal(headers[functionCallHeaders.pass], undefined)
  assert.equal(headers[functionCallHeaders.principal], undefined)
  assert.equal(headers[functionCallHeaders.caller], 'coordinator')
  assert.match(headers[functionCallHeaders.id], /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u)
})

test('the function host answers a handler that fails or runs past its deadline, naming the function and call in its log', async t => {
  const logs = []
  const host = await startFunctionHost(new Map([
    ['broken', () => { throw new Error('synthetic failure') }],
    ['slow', () => delay(300).then(() => new Response('late'))],
  ]), {
    authorize: functionHostAuthorizer(hostKey), coordinatorOnly: new Set(), functionTimeoutMs: 100,
    log: message => logs.push(message),
  })
  t.after(() => host.close())
  const call = name => fetch(host.origin + '/functions/' + name, { method: 'POST', headers: { authorization: 'Bearer ' + hostKey } })
  assert.equal((await call('broken')).status, 500)
  assert.equal((await call('slow')).status, 504)
  assert.equal(logs.length, 2)
  assert.match(logs[0], /^Function broken call [0-9a-f-]{36} failed\.$/u)
  assert.match(logs[1], /^Function slow call [0-9a-f-]{36} did not answer in time\.$/u)
})

test('an actor without a credential for a declared product is refused that product, and still served the function', async t => {
  const casework = await product(t)
  const statuses = []
  const run = await functionRun(t, {
    handlers: {
      both: async request => {
        const pass = request.headers.get(functionCallHeaders.pass)
        for (const path of ['/registry/permits/v1/records/permit-applications', '/registry/casework/v1/review-results']) {
          statuses.push((await run.internalCall(pass, path)).status)
        }
        return new Response(null, { status: 204 })
      },
    },
    // This officer holds a Casework credential and no BReg one.
    products: { casework: officerProducts('http://127.0.0.1:9', casework.origin).casework },
    functionProducts: { both: ['permits', 'casework'] },
  })
  assert.equal((await run.page('/api/functions/both')).status, 204)
  assert.deepEqual(statuses, [403, 200])
  assert.equal(casework.seen.length, 1)
  assert.ok(run.logs.some(line => /^Function both call [0-9a-f-]{36}: a call to permits was refused\.$/u.test(line)), run.logs.join('\n'))
})

test('the pass store forgets a pass at its end or its deadline', () => {
  const passes = createCallPasses()
  const forward = () => {}
  const live = passes.mint({ functionName: 'probe', callId: 'call-1', products: ['permits'], deadline: performance.now() + 60_000, forward })
  const expired = passes.mint({ functionName: 'probe', callId: 'call-2', products: ['permits'], deadline: performance.now() - 1, forward })
  assert.match(live, /^[A-Za-z0-9_-]{43}$/u)
  assert.notEqual(live, expired)
  assert.equal(passes.find(live).callId, 'call-1')
  assert.ok(passes.find(live).products.has('permits'))
  assert.equal(passes.find(expired), undefined)
  assert.equal(passes.find('x'.repeat(43)), undefined)
  passes.end(live)
  assert.equal(passes.find(live), undefined)
})
