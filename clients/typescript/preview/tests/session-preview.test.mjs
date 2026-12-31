import { strict as assert } from 'node:assert'
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { createServer, request as httpRequest } from 'node:http'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { gzipSync } from 'node:zlib'
import { browserProduct, previewPolicy, startPreviewGateway } from '../gateway.mjs'
import { createSessionPassForwarder } from '../gateway.mjs'
import { createCallPasses, functionDoorHeaders, startCallListener } from '../call-pass.mjs'
import { functionHostAuthorizer, startFunctionHost } from '../host.mjs'
import { createSessionGateway } from '../session-gateway.mjs'
import { unusedLoopbackPort } from '../../tests/loopback-ports.ts'
import { eventually, livenessLimit } from './preview-process.mjs'

const runId = '00000000000040008000000000000123'
const sessionCookie = 'registry-session-' + runId + '=opaque'
const sessionProblemType = 'https://id.registrystack.org/problems/registry-platform/session/'

test('a configured HTTPS preview accepts only its public browser origin and the two expected hosts', async t => {
  const publicDirectory = await mkdtemp(join(tmpdir(), 'registry-public-preview-'))
  t.after(() => rm(publicDirectory, { recursive: true }))
  await writeFile(join(publicDirectory, 'index.html'), '<p>Preview</p>')
  const publicOrigin = 'https://preview.example.test'
  const issuer = await listen(t, (request, response) => {
    if (request.url === '/logout') {
      response.writeHead(303, { location: 'https://preview.example.test/session/signed-out' }).end()
      return
    }
    if (request.url.startsWith('/authorize?redirect=')) {
      response.writeHead(303, { location: new URL(request.url, 'http://127.0.0.1').searchParams.get('redirect') }).end()
      return
    }
    if (request.url === '/authorize?oversize=1') {
      response.writeHead(200, { 'content-encoding': 'gzip' }).end(gzipSync('a'.repeat(4 * 1024 * 1024 + 1)))
      return
    }
    response.writeHead(200, {
      'set-cookie': ['__Secure-rstack_dev_session_' + runId + '=opaque; Path=/_rstack/issuer; Secure; HttpOnly', 'unrelated=opaque'],
      'x-private-fixture': 'value',
    }).end(request.url)
  })
  const gateway = await startPreviewGateway({
    origin: null, publicOrigin, issuerUpstream: issuer.origin, runId, publicDirectory, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9',
    session: { async check() { return { kind: 'answer', response: new Response(null, { status: 401 }) } } },
    sessionProducts: { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' } },
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => gateway.close())

  const send = (method, path, headers) => new Promise((resolve, reject) => {
    const request = httpRequest(gateway.origin + path, { method, headers }, response => {
      response.resume()
      resolve(response.statusCode)
    })
    request.on('error', reject).end()
  })
  const read = (host, origin) => send('GET', '/registry/permits/v1/records', {
    host, origin, 'registry-client': 'page',
    forwarded: 'host=preview.example.test;proto=https', 'x-forwarded-host': 'preview.example.test',
  })
  assert.equal(await read('preview.example.test', publicOrigin), 401)
  // A loopback Host with a browser Origin is a proxy misconfiguration: 421.
  assert.equal(await read(new URL(gateway.origin).host, publicOrigin), 421)
  assert.equal(await read('foreign.example.test', publicOrigin), 403)
  assert.equal(await read('preview.example.test', 'http://preview.example.test'), 403)
  assert.equal(await read('preview.example.test', gateway.origin), 403)
  const write = headers => send('POST', '/api/functions/missing', { host: 'preview.example.test', ...headers })
  assert.equal(await write({ origin: publicOrigin }), 404)
  assert.equal(await write({ referer: publicOrigin + '/' }), 404)
  assert.equal(await write({ referer: 'http://preview.example.test/' }), 403)
  assert.equal(await write({ referer: ['https://preview.example.test/', 'https://preview.example.test/'] }), 403)
  assert.equal(await write({ referer: 'https://user@preview.example.test/' }), 403)
  assert.equal(await write({ referer: 'https://PREVIEW.example.test:443/' }), 404)
  const logout = headers => send('GET', '/_rstack/issuer/logout', {
    host: 'preview.example.test', ...headers,
  })
  assert.equal(await logout({}), 403)
  assert.equal(await logout({ 'sec-fetch-site': 'cross-site' }), 403)
  assert.equal(await logout({ 'sec-fetch-site': 'none' }), 403)
  assert.equal(await logout({ 'sec-fetch-site': 'same-origin' }), 303)
  assert.equal(issuer.calls.filter(call => call.url === '/logout').length, 1)

  assert.equal(await write({ origin: gateway.origin }), 403)
  assert.equal(await send('POST', '/_rstack/issuer/authorize', { host: 'preview.example.test' }), 403)
  // Use httpRequest (not fetch) so the Host header is reliably set to the
  // public host. Node.js fetch ignores an explicit host override.
  const issuerRequest = path => new Promise((resolve, reject) => {
    const req = httpRequest(gateway.origin + '/_rstack/issuer' + path, {
      method: 'GET', headers: { host: 'preview.example.test' },
    }, response => {
      const chunks = []
      response.on('data', chunk => chunks.push(chunk))
      response.on('end', () => {
        const body = Buffer.concat(chunks).toString()
        resolve({
          status: response.statusCode,
          headers: response.headers,
          text: () => body,
          getSetCookie() { return response.headers['set-cookie'] ?? [] },
        })
      })
    })
    req.on('error', reject).end()
  })
  const picker = await issuerRequest('/authorize?state=fixture')
  assert.equal(picker.text(), '/authorize?state=fixture')
  assert.equal(picker.headers['x-private-fixture'] ?? null, null)
  assert.deepEqual(picker.getSetCookie(), ['__Secure-rstack_dev_session_' + runId + '=opaque; Path=/_rstack/issuer; Secure; HttpOnly'])
  for (const destination of ['http://127.0.0.1/session/callback', publicOrigin + '/other']) {
    assert.equal((await issuerRequest('/authorize?redirect=' + encodeURIComponent(destination))).status, 502)
  }
  assert.equal((await issuerRequest('/authorize?redirect=' + encodeURIComponent(publicOrigin + '/session/callback?state=fixture'))).status, 303)
  assert.equal((await issuerRequest('/authorize?oversize=1')).status, 502)
  for (const path of ['/token', '/jwks', '/revoke', '/%61uthorize']) {
    assert.equal((await issuerRequest(path)).status, 404)
  }
})

test('direct browser product routing selects only the primary BReg register', () => {
  const primary = { kind: 'breg' }
  const secondary = { kind: 'breg' }
  const review = { kind: 'casework' }
  const products = new Map([['primary', primary], ['secondary', secondary], ['review', review]])
  assert.equal(browserProduct(products, 'primary', 'primary'), primary)
  assert.equal(browserProduct(products, 'review', 'primary'), review)
  assert.equal(browserProduct(products, 'secondary', 'primary'), undefined)
})

test('root-relative assets remain public across multiple Session pages while a nested page prefix stays checked', async t => {
  const checked = []
  const session = {
    async check(request) {
      checked.push(request.target)
      return { kind: 'allow', headers: new Headers() }
    },
  }
  const root = await mkdtemp(join(tmpdir(), 'registry-session-pages-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Home</p>')
  await writeFile(join(root, 'review.html'), '<p>Review</p>')
  await writeFile(join(root, 'app.js'), 'globalThis.app = true')
  await mkdir(join(root, 'apply'))
  await writeFile(join(root, 'apply', 'app.js'), 'globalThis.apply = true')
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:8000', publicDirectory: root, session,
    sessionProducts: { permits: { origin: 'http://127.0.0.1:8000', kind: 'breg' } },
    sessionPages: ['/', '/review.html', '/apply/'],
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => gateway.close())

  assert.equal((await fetch(gateway.origin + '/app.js')).status, 200)
  assert.deepEqual(checked, [])
  assert.equal((await fetch(gateway.origin + '/review.html')).status, 200)
  assert.deepEqual(checked, ['/review.html'])
  assert.equal((await fetch(gateway.origin + '/apply/app.js')).status, 200)
  assert.deepEqual(checked, ['/review.html', '/apply/app.js'])
})

test('a Session-admitted HEAD for a built public page returns its GET headers with no body', async t => {
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url.startsWith('/check/public/') && ['GET', 'HEAD'].includes(request.method)) {
      response.writeHead(200, { 'x-envoy-auth-headers-to-remove': 'cookie,authorization' }).end()
      return
    }
    response.writeHead(302, {
      location: '/session/sign-in?return=%2Fstaff%2Findex.html',
      'registry-session-answer': '1', 'cache-control': 'no-store',
    }).end()
  })
  const session = createSessionGateway({ publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin })
  const staticFiles = new Map([
    ['/public/index.html', { type: 'text/html; charset=utf-8', data: Buffer.from('<p>Public page</p>') }],
    ['/staff/index.html', { type: 'text/html; charset=utf-8', data: Buffer.from('<p>Staff page</p>') }],
  ])
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', session,
    sessionPages: ['/public/', '/staff/'], generations: { current: () => ({ id: 1, staticFiles }) },
    preview: { page: '/public/index.html', functions: [], actors: { staff: { breg: {} } } },
  })
  t.after(() => gateway.close())
  const page = path => gateway.origin + path
  const get = await fetch(page('/public/index.html'))
  const head = await fetch(page('/public/index.html'), { method: 'HEAD' })
  assert.deepEqual(sessionPeer.calls.map(call => [call.method, call.url]), [
    ['GET', '/check/public/index.html'], ['HEAD', '/check/public/index.html'],
  ])
  const metadata = response => [response.status, response.headers.get('content-type'), response.headers.get('cache-control')]
  assert.deepEqual(metadata(get), [200, 'text/html; charset=utf-8', 'no-store'])
  assert.equal(await get.text(), '<p>Public page</p>')
  assert.deepEqual(metadata(head), metadata(get))
  assert.equal((await head.arrayBuffer()).byteLength, 0)

  const signed = await fetch(page('/staff/index.html'), { method: 'HEAD', redirect: 'manual' })
  assert.equal(signed.status, 302)
  assert.equal(signed.headers.get('location'), '/session/sign-in?return=%2Fstaff%2Findex.html')
  const missing = page('/public/missing.html')
  assert.equal((await fetch(missing, { method: 'HEAD' })).status, 403)
  assert.equal((await fetch(missing, { method: 'HEAD', headers: { 'Registry-Client': 'page' } })).status, 404)
})

test('a live frontend sends every page, asset and module through Session route checks', async t => {
  const sessionPeer = await listen(t, (request, response) => {
    if ([
      '/check/review.html', '/check/app.js', '/check/main.css', '/check/logo.svg', '/check/main.woff2',
      '/check/cached.js', '/check/src/main.ts', '/check/src/main.ts?import', '/check/apply/reviewer.ts?import',
      '/check/@vite/client',
    ].includes(request.url)) {
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-source-authorization',
      }).end()
      return
    }
    response.writeHead(302, {
      location: '/session/sign-in?return=' + encodeURIComponent(request.url.slice('/check'.length)),
      'registry-session-answer': '1',
      'cache-control': 'no-store',
    }).end()
  })
  const frontend = await listen(t, (request, response) => {
    if (request.url === '/cached.js') {
      response.writeHead(304).end()
      return
    }
    const html = request.url.endsWith('.html')
    const css = request.url.endsWith('.css')
    const image = request.url.endsWith('.svg')
    const font = request.url.endsWith('.woff2')
    const type = html ? 'text/html; charset=utf-8' : css ? 'text/css; charset=utf-8'
      : image ? 'image/svg+xml' : font ? 'font/woff2' : 'text/javascript; charset=utf-8'
    response.writeHead(200, { 'content-type': type })
      .end(html ? '<p>live frontend</p>' : css ? 'body { color: green }' : image ? '<svg></svg>'
        : font ? 'fixture font' : 'globalThis.live = true')
  })
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin,
    checkOrigin: sessionPeer.origin,
    actorProfiles: { reviewer: null },
  })
  const options = {
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9',
    devUiUrl: new URL(frontend.origin), session,
    generations: { current: () => ({ staticFiles: new Map([['/app.js', { type: 'text/javascript; charset=utf-8' }]]) }) },
    sessionProducts: { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' } },
    sessionPages: ['/', '/review.html', '/apply/'],
    preview: { page: '/', functions: [], actors: { reviewer: { breg: {} } } },
  }
  const gateway = await startPreviewGateway(options)
  t.after(() => gateway.close())
  const headers = {
    cookie: sessionCookie + '; application=ordinary',
    authorization: 'Bearer browser-forged',
    'registry-client': 'page',
    'registry-call-pass': 'browser-forged',
    'registry-source-profile': 'browser-forged',
  }
  const get = (path, destination) => fetch(gateway.origin + path, {
    headers: { ...headers, 'sec-fetch-dest': destination }, redirect: 'manual',
  })

  assert.equal((await get('/review.html', 'document')).status, 200)
  assert.equal((await get('/app.js', 'script')).status, 200)
  assert.equal((await get('/main.css', 'style')).status, 200)
  assert.equal((await get('/logo.svg', 'image')).status, 200)
  assert.equal((await get('/main.woff2', 'font')).status, 200)
  assert.equal((await get('/cached.js', 'script')).status, 304)
  assert.equal((await get('/src/main.ts', 'script')).status, 200)
  assert.equal((await get('/src/%6dain.ts?import', 'script')).status, 200)
  assert.equal((await get('/apply/app.js', 'script')).status, 302)
  const scopedModule = await get('/%61pply/main.ts?import', 'script')
  assert.equal(scopedModule.status, 302)
  assert.match(scopedModule.headers.get('location'), /return=%2Fapply%2Fmain.ts%3Fimport$/u)
  assert.equal((await get('/%61pply/reviewer.ts?import', 'script')).status, 200)
  for (const path of ['/registry-call-pass', '/registry-call-pass/child.ts', '/src/%invalid.ts']) {
    assert.equal((await get(path, 'script')).status, 404, path)
  }
  assert.equal((await get('/', 'document')).status, 302)
  assert.equal((await get('/@vite/client', 'script')).status, 200)
  assert.equal((await get('/app.js', 'document')).status, 200)
  assert.deepEqual(sessionPeer.calls.map(call => call.url), [
    '/check/review.html', '/check/app.js', '/check/main.css', '/check/logo.svg', '/check/main.woff2',
    '/check/cached.js', '/check/src/main.ts', '/check/src/main.ts?import', '/check/apply/app.js',
    '/check/apply/main.ts?import', '/check/apply/reviewer.ts?import', '/check/', '/check/@vite/client', '/check/app.js',
  ])
  assert.deepEqual(frontend.calls.map(call => call.url), [
    '/review.html', '/app.js', '/main.css', '/logo.svg', '/main.woff2', '/cached.js', '/src/main.ts', '/src/%6dain.ts?import',
    '/%61pply/reviewer.ts?import', '/@vite/client', '/app.js',
  ])
  for (const call of frontend.calls) {
    assert.equal(call.headers.cookie, undefined)
    assert.equal(call.headers.authorization, undefined)
    assert.equal(call.headers['registry-call-pass'], undefined)
    assert.equal(call.headers['registry-source-profile'], undefined)
  }
  const native = await startPreviewGateway({ ...options, sessionPages: [] })
  t.after(() => native.close())
  const callsBefore = frontend.calls.length
  const nativeAsset = await fetch(native.origin + '/app.js', {
    headers: { 'sec-fetch-dest': 'script' }, redirect: 'manual',
  })
  assert.equal(nativeAsset.status, 200, 'A native live preview checks asset requests.')
  assert.equal(sessionPeer.calls.at(-1).url, '/check/app.js')
  assert.equal(frontend.calls.length, callsBefore + 1)
})

async function listen(t, handler) {
  const calls = []
  const server = createServer(async (request, response) => {
    const body = []
    for await (const chunk of request) body.push(chunk)
    const call = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(body).toString() }
    calls.push(call)
    await handler(request, response, call)
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  return { origin: 'http://127.0.0.1:' + server.address().port, calls }
}

test('one Session-backed gateway forwards public routes and checks pages and authored BReg calls', async t => {
  const checkedBearer = 'Bearer e30.' + Buffer.from(JSON.stringify({ rstack_dev_actor: 'applicant' })).toString('base64url') + '.signature'
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/session/sign-in') {
      response.writeHead(303, {
        location: '/signed-in',
        'set-cookie': [
          'registry-signin-' + runId + '=pending; Path=/; HttpOnly; SameSite=Lax',
          'application=ordinary; Path=/; HttpOnly',
        ],
      }).end()
      return
    }
    if (request.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        signIn: 'preview', claims: { sub: 'fixture', rstack_dev_actor: 'applicant' },
      }))
      return
    }
    if (request.url === '/session/acting-for') {
      if (request.method === 'PUT') {
        response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' })
          .end(JSON.stringify({ peer: 'put' }))
        return
      }
      if (request.method === 'DELETE') {
        response.writeHead(204, { 'cache-control': 'no-store' }).end()
        return
      }
    }
    if (request.url === '/check/' && request.headers.cookie === undefined) {
      response.writeHead(302, {
        location: '/session/sign-in?return=%2F', 'registry-session-answer': '1', 'cache-control': 'no-store',
      }).end()
      return
    }
    assert.ok(request.url.startsWith('/check/'), request.url)
    response.writeHead(200, {
      ...(request.url.startsWith('/check/registry/') && { authorization: checkedBearer }),
      'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-source-authorization',
    }).end()
  })
  const product = await listen(t, (_request, response) => response.writeHead(200, { 'content-type': 'application/json' }).end('{}'))
  const casework = await listen(t, (_request, response) => response.writeHead(403).end())
  const root = await mkdtemp(join(tmpdir(), 'registry-session-preview-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Signed page</p>')
  await writeFile(join(root, 'app.js'), 'globalThis.previewAsset = true')
  const actorProfiles = { applicant: 'permit-applicant', officer: 'permit-officer' }
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin,
    checkOrigin: sessionPeer.origin,
    actorProfiles,
    products: {
      permits: { origin: product.origin, actorProfiles },
      casework: { origin: casework.origin, actorProfiles: { applicant: null, officer: 'permit-officer' } },
    },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: product.origin, publicDirectory: root, session,
    sessionProducts: {
      permits: { origin: product.origin, kind: 'breg' },
      casework: { origin: casework.origin, kind: 'casework' },
    },
    preview: {
      page: '/', functions: [], actors: {
        applicant: { breg: { get: ['/v1/records/permits'] }, casework: { get: ['/v1/review-tasks'] } },
        officer: { breg: { post: ['/v1/records/permits'] }, casework: { get: ['/v1/review-tasks'] } },
      },
    },
  })
  t.after(() => gateway.close())

  const unsigned = await fetch(gateway.origin + '/', { redirect: 'manual' })
  assert.equal(unsigned.status, 302)
  assert.equal(unsigned.headers.get('location'), '/session/sign-in?return=%2F')
  const checksBeforeAsset = sessionPeer.calls.filter(call => call.url.startsWith('/check/')).length
  const asset = await fetch(gateway.origin + '/app.js')
  assert.equal(asset.status, 200)
  assert.equal(await asset.text(), 'globalThis.previewAsset = true')
  assert.equal(sessionPeer.calls.filter(call => call.url.startsWith('/check/')).length, checksBeforeAsset)
  assert.equal(product.calls.length, 0)
  const signIn = await fetch(gateway.origin + '/session/sign-in', { redirect: 'manual' })
  assert.equal(signIn.status, 303)
  assert.deepEqual(signIn.headers.getSetCookie(), [
    'registry-signin-' + runId + '=pending; Path=/; HttpOnly; SameSite=Lax',
    'application=ordinary; Path=/; HttpOnly',
  ])
  const actingForBody = JSON.stringify({ synthetic: 'fixture' })
  const putActingFor = await fetch(gateway.origin + '/session/acting-for', {
    method: 'PUT',
    headers: { origin: gateway.origin, 'content-type': 'application/json' },
    body: actingForBody,
  })
  assert.equal(putActingFor.status, 200)
  assert.equal(putActingFor.headers.get('content-type'), 'application/json')
  assert.equal(putActingFor.headers.get('cache-control'), 'no-store')
  assert.equal(await putActingFor.text(), JSON.stringify({ peer: 'put' }))
  const deleteActingFor = await fetch(gateway.origin + '/session/acting-for', {
    method: 'DELETE',
    headers: { origin: gateway.origin },
  })
  assert.equal(deleteActingFor.status, 204)
  assert.equal(deleteActingFor.headers.get('cache-control'), 'no-store')
  assert.equal((await deleteActingFor.arrayBuffer()).byteLength, 0)
  assert.deepEqual(
    sessionPeer.calls
      .filter(call => call.url === '/session/acting-for')
      .map(call => ({
        method: call.method,
        url: call.url,
        body: call.body,
        contentType: call.headers['content-type'],
        origin: call.headers.origin,
      })),
    [
      {
        method: 'PUT',
        url: '/session/acting-for',
        body: actingForBody,
        contentType: 'application/json',
        origin: gateway.origin,
      },
      {
        method: 'DELETE',
        url: '/session/acting-for',
        body: '',
        contentType: undefined,
        origin: gateway.origin,
      },
    ],
  )
  const pageHeaders = { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' }
  assert.equal(await (await fetch(gateway.origin + '/', { headers: pageHeaders })).text(), '<p>Signed page</p>')
  const checkpoints = sessionPeer.calls.length
  const foreignFunction = await fetch(gateway.origin + '/api/functions/missing', {
    method: 'POST', headers: { ...pageHeaders, origin: 'https://other.invalid' },
  })
  assert.equal(foreignFunction.status, 403)
  assert.equal(sessionPeer.calls.length, checkpoints, 'The gateway checks the origin before asking about the function.')

  const allowed = await fetch(gateway.origin + '/registry/permits/v1/records/permits?rstack_dev_actor=officer', {
    headers: { ...pageHeaders, 'rstack-dev-actor': 'officer', authorization: 'Bearer forged' },
  })
  assert.equal(allowed.status, 200)
  assert.deepEqual(product.calls.map(call => [call.url, call.headers.authorization, call.headers.cookie]), [
    ['/v1/records/permits?rstack_dev_actor=officer&accessProfile=permit-applicant', checkedBearer, undefined],
  ])
  const ungranted = await fetch(gateway.origin + '/registry/casework/v1/review-tasks?limit=5&accessProfile=officer', {
    headers: pageHeaders,
  })
  assert.equal(ungranted.status, 403)
  assert.deepEqual(casework.calls.map(call => [call.url, call.headers.authorization]), [
    ['/v1/review-tasks?limit=5&accessProfile=officer', checkedBearer],
  ])
  assert.equal((await fetch(gateway.origin + '/registry/permits/v1/records/permits', {
    method: 'POST', headers: pageHeaders,
  })).status, 404)
  assert.ok(sessionPeer.calls.some(call => call.url === '/check/'))
  assert.ok(sessionPeer.calls.some(call => call.url.startsWith('/check/registry/permits/')))
  assert.ok(sessionPeer.calls.every(call => call.url !== '/session/me'), 'Direct product calls use the checked product identity.')
})

test('only the selected actor can place and read a document through the declared routes', async t => {
  const documents = {
    post: ['/v1/documents'],
    put: ['/v1/uploads/{uploadId}/content'],
    get: ['/v1/documents/{documentId}', '/v1/documents/{documentId}/versions/{versionId}/content'],
  }
  const preview = { page: '/', functions: [], actors: { applicant: { documents }, officer: {} } }
  for (const routes of [
    { get: ['/v1/documents'] }, { post: ['/v1/documents/{documentId}/grants'] },
    { delete: ['/v1/documents/{documentId}'] }, { get: ['/v1/documents/{recordId}'] },
  ]) {
    assert.throws(() => previewPolicy({ ...preview, actors: { applicant: { documents: routes } } }),
      /Document Store/u)
  }
  const product = await listen(t, (_request, response) => response.writeHead(204).end())
  let actor = 'applicant'
  const peer = await listen(t, (_request, response) => {
    const payload = Buffer.from(JSON.stringify({ rstack_dev_actor: actor })).toString('base64url')
    response.writeHead(200, {
      authorization: 'Bearer e30.' + payload + '.signature',
      'txn-token': 'checked-page-context',
      'x-envoy-auth-headers-to-remove': 'cookie',
    }).end()
  })
  // The Document Store selects its own profile from the checked credential.
  const actorProfiles = { applicant: null, officer: null }
  const session = createSessionGateway({
    publicOrigin: peer.origin, checkOrigin: peer.origin, actorProfiles,
    products: { documents: { origin: product.origin, actorProfiles } },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', session, preview,
    generations: { current: () => ({ staticFiles: new Map() }) },
    sessionProducts: {
      permits: { origin: 'http://127.0.0.1:9', kind: 'breg' },
      documents: { origin: product.origin, kind: 'documents' },
    },
    sessionRoutes: [{ product: 'documents', prefix: '/applicant-documents/', rewrite: '/v1/' }],
    sessionPages: ['/'],
  })
  t.after(() => gateway.close())
  const call = async (method, path) => (await fetch(gateway.origin + '/applicant-documents/' + path, {
    method, headers: { cookie: sessionCookie, 'registry-client': 'page', origin: gateway.origin },
  })).status
  const id = '00000000-0000-4000-8000-000000000001'
  const version = '00000000-0000-4000-8000-000000000002'
  const paths = [
    ['POST', 'documents'], ['PUT', 'uploads/' + id + '/content'], ['GET', 'documents/' + id],
    ['GET', 'documents/' + id + '/versions/' + version + '/content'],
  ]
  for (const [method, path] of paths) assert.equal(await call(method, path), 204, path)
  assert.equal(await call('GET', 'documents'), 404)
  assert.equal(await call('GET', 'documents/bad-id'), 404)
  assert.equal(await call('GET', 'documents/' + id + '/versions/bad/content'), 404)
  assert.equal(await call('PUT', 'uploads/bad/content'), 404)
  actor = 'officer'
  for (const [method, path] of paths) assert.equal(await call(method, path), 404, path)
  assert.deepEqual(product.calls.map(call => [call.method, call.url]),
    paths.map(([method, path]) => [method, '/v1/' + path]))
  for (const { headers } of product.calls) assert.equal(headers['txn-token'], 'checked-page-context')
})

test('an authored product prefix may start with an underscore without relaxing its request suffix', async t => {
  const payload = Buffer.from(JSON.stringify({ rstack_dev_actor: 'applicant' })).toString('base64url')
  const bearer = 'Bearer e30.' + payload + '.signature'
  let authorized = true
  const sessionPeer = await listen(t, (request, response) => {
    assert.ok([
      '/check/_staff/permits?limit=5',
      '/check/_staff/_private?limit=5',
      '/check/_staff//permits?limit=5',
    ].includes(request.url), request.url)
    response.writeHead(200, {
      ...(authorized && { authorization: bearer }),
      'x-envoy-auth-headers-to-remove': 'cookie',
    }).end()
  })
  const product = await listen(t, (_request, response) => response.writeHead(204).end())
  const root = await mkdtemp(join(tmpdir(), 'registry-authored-session-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Signed page</p>')
  const actorProfiles = { applicant: 'permit-applicant' }
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin,
    actorProfiles, products: { permits: { origin: product.origin, actorProfiles } },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: product.origin, publicDirectory: root, session,
    sessionProducts: { permits: { origin: product.origin, kind: 'breg' } },
    sessionRoutes: [{ product: 'permits', prefix: '/_staff/', rewrite: '/v1/records/' }],
    sessionPages: ['/'],
    preview: { page: '/', functions: [], actors: {
      applicant: { breg: { get: ['/v1/records/permits'] } },
    } },
  })
  t.after(() => gateway.close())
  const url = gateway.origin + '/_staff/permits?limit=5'
  const headers = { cookie: sessionCookie, 'registry-client': 'page', authorization: bearer }
  assert.equal((await fetch(url, { headers })).status, 204)
  assert.deepEqual(product.calls.map(call => [call.url, call.headers.authorization, call.headers.cookie]), [
    ['/v1/records/permits?limit=5&accessProfile=permit-applicant', bearer, undefined],
  ])
  assert.equal((await fetch(gateway.origin + '/_staff/_private?limit=5', { headers })).status, 404)
  assert.equal((await fetch(gateway.origin + '/_staff//permits?limit=5', { headers })).status, 404)
  assert.deepEqual(sessionPeer.calls.map(call => call.url), [
    '/check/_staff/permits?limit=5',
    '/check/_staff/_private?limit=5',
    '/check/_staff//permits?limit=5',
  ])
  assert.equal(product.calls.length, 1)
  authorized = false
  assert.equal((await fetch(url, { headers })).status, 403)
  assert.equal(product.calls.length, 1)
})

test('an authored sign-in checks the function role before admission without exposing its actor', async t => {
  const callId = '1'.repeat(32)
  const pass = 'rsp1_foreign2_' + 'A'.repeat(43)
  const actorProfiles = { applicant: 'permit-applicant', clerk: 'permit-clerk' }
  let actor = 'clerk'
  let admitted = 0
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ signIn: 'external', claims: {} }))
      return
    }
    if (request.url === '/check/service/records/') {
      assert.equal(request.method, 'GET')
      const payload = Buffer.from(JSON.stringify({ rstack_dev_actor: actor })).toString('base64url')
      response.writeHead(200, {
        authorization: 'Bearer e30.' + payload + '.signature',
        'x-envoy-auth-headers-to-remove': 'cookie',
      }).end()
      return
    }
    assert.equal(request.url, '/check/api/functions/who')
    admitted++
    const caller = Buffer.from(JSON.stringify({
      kind: 'person', via: 'page',
      person: { signInKind: 'external', issuer: 'http://issuer.example', subject: actor + '-subject', claims: {} },
    })).toString('base64url')
    response.writeHead(200, {
      'registry-call-pass': pass,
      'registry-call-id': callId,
      'registry-call-timeout': '9000',
      'registry-call-caller': caller,
      'registry-call-acting-for': 'bnVsbA',
      traceparent: '00-' + callId + '-' + '2'.repeat(16) + '-01',
      'x-envoy-auth-headers-to-remove': 'authorization',
    }).end()
  })
  const host = await listen(t, (_request, response) => response.writeHead(204).end())
  const root = await mkdtemp(join(tmpdir(), 'registry-authored-session-function-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Signed page</p>')
  const products = { permits: { origin: host.origin, actorProfiles } }
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin, actorProfiles, products,
    callerActors: Object.keys(actorProfiles).map(actor => ['external', 'http://issuer.example', actor + '-subject', actor]),
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: host.origin, publicDirectory: root, session,
    application: host.origin, sessionProducts: { permits: { origin: host.origin, kind: 'breg' } },
    sessionRoutes: [{ product: 'permits', prefix: '/service/records/', rewrite: '/v1/records/', signIns: ['external'] }],
    sessionPages: ['/'],
    preview: { page: '/', functions: ['who'], functionActors: { who: ['applicant'] }, actors: {
      applicant: { breg: { get: ['/v1/records/permits'] } },
      clerk: { breg: { get: ['/v1/records/permits'] } },
    } },
  })
  t.after(() => gateway.close())
  const url = gateway.origin + '/api/functions/who'
  const headers = { cookie: sessionCookie, 'registry-client': 'page' }
  assert.equal((await fetch(url, { headers })).status, 403)
  assert.equal(admitted, 0)
  actor = 'applicant'
  assert.equal((await fetch(url, { headers: { ...headers, 'registry-call-acting-for': 'forged' } })).status, 204)
  assert.equal(admitted, 1)
  assert.equal(host.calls[0].headers['registry-call-acting-for'], 'bnVsbA')
  assert.equal(host.calls[0].headers.authorization, undefined)
})

test('a public function reaches Session without an actor and strips visitor and host headers', async t => {
  const trace = '00-' + 'e'.repeat(32) + '-' + 'f'.repeat(16) + '-01'
  const callId = '1'.repeat(32)
  const pass = 'rsp1_foreign2_' + 'A'.repeat(43)
  const caller = Buffer.from(JSON.stringify({ kind: 'public', via: 'public' })).toString('base64url')
  let previewOrigin
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/check/api/functions/search') {
      if (request.headers.origin === 'https://other.example'
        || (request.method === 'POST' && request.headers.origin !== previewOrigin)) {
        response.writeHead(403, { 'registry-session-answer': '1' }).end()
        return
      }
      response.writeHead(200, {
        'registry-call-pass': pass, 'registry-call-id': callId, 'registry-call-timeout': '9000',
        'registry-call-caller': caller, traceparent: '00-' + callId + '-' + '2'.repeat(16) + '-01',
        'x-envoy-auth-headers-to-remove': 'cookie,authorization',
      }).end()
      return
    }
    response.writeHead(401, { 'cache-control': 'no-store', 'registry-session-answer': '1' }).end()
  })
  const host = await listen(t, (_request, response) => {
    response.writeHead(200, {
      'content-type': 'application/json', 'cache-control': 'public, max-age=600',
      'set-cookie': 'application=opaque', 'registry-function-product-refused': 'true',
      'registry-call-id': callId, traceparent: trace,
    }).end('{"available":true}')
  })
  const session = createSessionGateway({ publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin })
  const root = await mkdtemp(join(tmpdir(), 'registry-public-function-preview-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Search</p>')
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: host.origin, session, application: host.origin, publicDirectory: root,
    sessionProducts: { permits: { origin: host.origin, kind: 'breg' } },
    preview: { page: '/', functions: ['search', 'staff'], publicFunctions: ['search'], actors: { staff: { breg: {} } } },
  })
  t.after(() => gateway.close())
  previewOrigin = gateway.origin
  const url = gateway.origin + '/api/functions/'
  assert.equal((await fetch(url + 'search', { headers: { origin: 'https://other.example' } })).status, 403)
  assert.equal((await fetch(url + 'search', { method: 'POST' })).status, 403)
  for (const method of ['GET', 'POST']) {
    const response = await fetch(url + 'search', { method, headers: {
      ...method === 'POST' && { origin: gateway.origin, cookie: sessionCookie },
      traceparent: trace, tracestate: 'canary=private', baggage: 'canary=private',
      'x-forwarded-for': '192.0.2.1', 'user-agent': 'visitor-canary',
    } })
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { available: true })
    assert.equal(response.headers.get('cache-control'), 'no-store')
    for (const name of ['set-cookie', 'registry-function-product-refused', 'registry-call-id', 'traceparent']) {
      assert.equal(response.headers.get(name), null, name)
    }
  }
  assert.equal(sessionPeer.calls.length, 4)
  assert.ok(sessionPeer.calls.every(call => call.url === '/check/api/functions/search'))
  assert.equal(sessionPeer.calls[3].headers.cookie, undefined)
  assert.equal(host.calls.length, 2)
  for (const call of host.calls) {
    assert.equal(call.headers['registry-call-caller'], caller)
    assert.equal(call.headers['registry-call-acting-for'], undefined)
    assert.notEqual(call.headers.traceparent, trace)
    assert.notEqual(call.headers['user-agent'], 'visitor-canary')
    for (const name of ['cookie', 'tracestate', 'baggage', 'x-forwarded-for']) assert.equal(call.headers[name], undefined, name)
  }
  assert.equal((await fetch(url + 'staff', { headers: { 'registry-client': 'page' } })).status, 401)
  assert.equal(sessionPeer.calls.at(-1).url, '/session/me')
})

test('the preview host omits a public call failure from its per-call logs', async t => {
  const logs = []
  const fail = async () => { throw new Error('test handler failure') }
  const host = await startFunctionHost(new Map([['search', fail], ['staff', fail]]), {
    authorize: () => 'gateway', machineOnly: new Set(), machineFunctions: new Set(),
    log: line => logs.push(line),
  })
  t.after(() => host.close())
  const caller = Buffer.from(JSON.stringify({ kind: 'public', via: 'public' })).toString('base64url')
  assert.equal((await fetch(host.origin + '/functions/search', { headers: {
    'registry-call-caller': caller, 'registry-call-id': '1'.repeat(32),
  } })).status, 500)
  assert.deepEqual(logs, [])
  assert.equal((await fetch(host.origin + '/functions/staff', { headers: {
    'registry-call-id': '2'.repeat(32),
  } })).status, 500)
  assert.equal(logs.length, 1)
  assert.match(logs[0], /Function staff call/u)
})

test('a page function receives only the call pass and caller Session admitted', async t => {
  await checkPageCaller(t, false)
})

test('a page service function receives the admitted local claimant alias', async t => {
  await checkPageCaller(t, true)
})

async function checkPageCaller(t, asService) {
  const callId = '1'.repeat(32)
  const pass = 'rsp1_foreign2_' + 'A'.repeat(43)
  const personCaller = {
    kind: 'person', via: 'page', person: {
      subject: 'applicant-subject', issuer: 'http://issuer.example', signInKind: 'preview',
      claims: { rstack_dev_actor: 'applicant', name: 'Applicant' },
    },
  }
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const caller = encode(personCaller)
  const traceparent = '00-' + callId + '-' + '2'.repeat(16) + '-01'
  let malformed
  const releases = []
  let admittedActor = 'applicant'
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ claims: { rstack_dev_actor: admittedActor } }))
      return
    }
    if (request.url === '/pass/registry-call-pass') {
      releases.push([request.method, request.headers.authorization, request.headers['registry-function-status']])
      response.writeHead(204).end()
      return
    }
    assert.equal(request.url, '/check/api/functions/who?literal=%2F')
    response.writeHead(200, {
      'registry-call-pass': pass,
      'registry-call-id': callId,
      'registry-call-timeout': '9000',
      ...(malformed === 'caller' ? {} : { 'registry-call-caller': caller }),
      traceparent,
      ...(malformed === 'removal' ? {} : { 'x-envoy-auth-headers-to-remove': 'authorization' }),
    }).end()
  })
  const received = []
  const host = await listen(t, (request, response, call) => {
    received.push(call)
    response.writeHead(204).end()
  })
  const root = await mkdtemp(join(tmpdir(), 'registry-session-function-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin, passCheckOrigin: sessionPeer.origin,
    actorProfiles: { applicant: 'permit-applicant' },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', publicDirectory: root,
    application: host.origin, session,
    preview: {
      page: '/', functions: ['who'], actors: { applicant: { breg: {} }, officer: { breg: {} } },
      functionActors: { who: ['applicant', 'officer'] },
    },
    passes: { mint: () => assert.fail('Session page calls must not mint a local pass'), end: () => {} },
    functionProducts: { who: ['permits'] }, declarationDigest: 'd'.repeat(64),
    ...(asService && { functionServiceProducts: { who: { role: 'writer', products: ['permits'] } } }),
  })
  t.after(() => gateway.close())
  const answer = await fetch(gateway.origin + '/api/functions/who?literal=%2F', {
    method: 'POST',
    headers: {
      cookie: sessionCookie + '; rstack_dev_session_' + runId + '=issuer; rstack_dev_session_preference=harmless; theme=dark',
      origin: gateway.origin, 'registry-client': 'page',
      authorization: 'Bearer forged', 'registry-call-pass': 'forged', 'registry-call-caller': 'forged',
    },
  })
  assert.equal(answer.status, 204)
  assert.equal(answer.headers.get('registry-call-id'), callId)
  assert.equal(received.length, 1)
  assert.equal(received[0].url, '/functions/who?literal=%2F')
  const forwardedCall = Object.fromEntries([
    'registry-call-pass', 'registry-call-id', 'registry-call-timeout', 'registry-call-caller', 'traceparent',
  ].map(name => [name, received[0].headers[name]]))
  const forwardedTimeout = Number(forwardedCall['registry-call-timeout'])
  delete forwardedCall['registry-call-timeout']
  assert.deepEqual(forwardedCall, {
    'registry-call-pass': pass,
    'registry-call-id': callId,
    'registry-call-caller': asService
      ? encode({ ...personCaller, person: { ...personCaller.person, signInKind: 'applicant' } }) : caller,
    traceparent,
  })
  assert(forwardedTimeout >= 1 && forwardedTimeout <= 9000, String(forwardedTimeout))
  assert.equal(received[0].headers.authorization, undefined)
  assert.equal(received[0].headers.cookie, 'rstack_dev_session_preference=harmless; theme=dark')
  malformed = 'caller'
  const refused = await fetch(gateway.origin + '/api/functions/who?literal=%2F', {
    method: 'POST', headers: { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' },
  })
  assert.equal(refused.status, 503)
  assert.equal((await refused.json()).code, 'session.unavailable')
  assert.equal(received.length, 1)
  assert.deepEqual(releases, [['DELETE', 'Bearer ' + pass, '503']])

  malformed = 'removal'
  const failedClosed = await fetch(gateway.origin + '/api/functions/who?literal=%2F', {
    method: 'POST', headers: { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' },
  })
  assert.equal(failedClosed.status, 503)
  assert.match(failedClosed.headers.get('registry-call-id'), /^[0-9a-f]{32}$/u)
  assert.equal((await failedClosed.json()).code, 'session.unavailable')
  assert.equal(received.length, 1)
  assert.deepEqual(releases, [
    ['DELETE', 'Bearer ' + pass, '503'],
    ['DELETE', 'Bearer ' + pass, '503'],
  ])
  if (asService) {
    malformed = undefined
    admittedActor = 'officer'
    const mismatch = await fetch(gateway.origin + '/api/functions/who?literal=%2F', {
      method: 'POST', headers: { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' },
    })
    assert.equal(mismatch.status, 403)
    assert.equal(received.length, 1)
    assert.deepEqual(releases.at(-1), ['DELETE', 'Bearer ' + pass, '403'])
  }
}

test('Session page functions enforce per-caller concurrency per signed-in person', { timeout: livenessLimit }, async t => {
  const started = new Map(['alice', 'bob'].map(subject => [subject, Promise.withResolvers()]))
  const streams = new Map()
  const module = {
    handle(request) {
      const caller = JSON.parse(Buffer.from(request.headers.get('registry-call-caller'), 'base64url').toString('utf8'))
      const subject = caller.person.subject
      started.get(subject)?.resolve()
      return new Response(new ReadableStream({
        start(controller) {
          streams.set(subject, controller)
          controller.enqueue(new TextEncoder().encode(subject))
        },
      }))
    },
    notStarted: () => Response.json({ code: 'function.not-started' }, { status: 503, headers: { 'retry-after': '1' } }),
  }
  const host = await startFunctionHost(new Map([['who', module]]), {
    authorize: () => 'gateway', machineOnly: new Set(), machineFunctions: new Set(),
    functionLimits: { who: { timeoutSeconds: 10, bodyBytes: 1, concurrency: { perCaller: 1, total: 2 } } },
  })
  t.after(async () => {
    for (const stream of streams.values()) stream.close()
    await host.close()
  })
  let call = 0
  const session = {
    actor: async () => ({ kind: 'actor', actor: 'applicant', profile: 'permit-applicant' }),
    check: async ({ headers }) => {
      const subject = /person=(alice|bob)/u.exec(headers.get('cookie') ?? '')?.[1]
      assert(subject)
      const digit = String(++call)
      const caller = Buffer.from(JSON.stringify({
        kind: 'person', via: 'page', person: {
          subject, issuer: 'https://issuer.example', signInKind: 'preview', claims: { rstack_dev_actor: 'applicant' },
        },
      })).toString('base64url')
      return { kind: 'allow', headers: new Headers({
        'registry-call-pass': 'rsp1_foreign2_' + digit.repeat(43),
        'registry-call-id': digit.repeat(32),
        'registry-call-timeout': '30000',
        'registry-call-caller': caller,
        traceparent: '00-' + digit.repeat(32) + '-' + digit.repeat(16) + '-01',
      }) }
    },
    release: async () => true,
  }
  const root = await mkdtemp(join(tmpdir(), 'registry-session-concurrency-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', publicDirectory: root,
    application: host.origin, session,
    preview: {
      page: '/', functions: ['who'], actors: { applicant: { breg: {} } }, functionActors: { who: ['applicant'] },
    },
    functionProducts: { who: ['permits'] },
    functionLimits: { who: { bodyBytes: 1 } },
    declarationDigest: 'd'.repeat(64),
  })
  t.after(() => gateway.close())
  const invoke = subject => fetch(gateway.origin + '/api/functions/who', {
    headers: {
      cookie: sessionCookie + '; person=' + subject, origin: gateway.origin, 'registry-client': 'page',
      'x-registry-preview-caller': 'request-forgery',
    },
  })

  const alice = invoke('alice')
  await started.get('alice').promise
  const bob = invoke('bob')
  const bobOutcome = await Promise.race([
    started.get('bob').promise.then(() => 'started'),
    bob.then(answer => 'answered:' + answer.status),
  ])
  assert.equal(bobOutcome, 'started')
  const duplicate = await invoke('alice')
  assert.equal(duplicate.status, 503)
  assert.equal((await duplicate.json()).code, 'function.not-started')

  streams.get('alice').close()
  streams.get('bob').close()
  streams.clear()
  assert.deepEqual(await Promise.all([alice, bob].map(async pending => {
    const answer = await pending
    return [answer.status, await answer.text()]
  })), [
    [200, 'alice'], [200, 'bob'],
  ])
})

test('a Session function upload consumes the timeout forwarded to the host', { timeout: livenessLimit }, async t => {
  const admitted = Promise.withResolvers()
  const callId = '6'.repeat(32)
  const caller = Buffer.from(JSON.stringify({
    kind: 'person', via: 'page', person: {
      subject: 'applicant-subject', issuer: 'https://issuer.example', signInKind: 'preview',
      claims: { rstack_dev_actor: 'applicant' },
    },
  })).toString('base64url')
  const session = {
    actor: async () => ({ kind: 'actor', actor: 'applicant', profile: 'permit-applicant' }),
    check: async () => {
      admitted.resolve()
      return { kind: 'allow', headers: new Headers({
        'registry-call-pass': 'rsp1_foreign2_' + 'F'.repeat(43),
        'registry-call-id': callId,
        'registry-call-timeout': '5000',
        'registry-call-caller': caller,
        traceparent: '00-' + callId + '-' + '7'.repeat(16) + '-01',
      }) }
    },
    release: async () => true,
  }
  const host = await listen(t, (_request, response) => response.writeHead(204).end())
  const root = await mkdtemp(join(tmpdir(), 'registry-session-upload-timeout-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', publicDirectory: root,
    application: host.origin, session,
    preview: {
      page: '/', functions: ['who'], actors: { applicant: { breg: {} } }, functionActors: { who: ['applicant'] },
    },
    functionProducts: { who: ['permits'] },
    functionLimits: { who: { bodyBytes: 2 } },
    declarationDigest: 'd'.repeat(64),
  })
  t.after(() => gateway.close())
  const answer = new Promise((resolve, reject) => {
    const upload = httpRequest(gateway.origin + '/api/functions/who', {
      method: 'POST',
      headers: {
        cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page', 'content-length': '2',
      },
    }, response => {
      response.resume()
      response.once('end', () => resolve(response))
    })
    upload.once('error', reject)
    upload.write('a')
    void admitted.promise.then(async () => {
      await new Promise(resolve => setTimeout(resolve, 100))
      upload.end('b')
    })
  })

  assert.equal((await answer).statusCode, 204)
  assert.equal(host.calls.length, 1)
  assert.equal(host.calls[0].body, 'ab')
  const remaining = Number(host.calls[0].headers['registry-call-timeout'])
  assert(remaining >= 1 && remaining < 4950, String(remaining))
})

test('page function origin, availability and actor rules refuse before Session admits a pass', async t => {
  const callId = '4'.repeat(32)
  const pass = 'rsp1_foreign2_' + 'B'.repeat(43)
  const caller = Buffer.from(JSON.stringify({
    kind: 'person', via: 'page', person: {
      subject: 'officer-subject', issuer: 'http://issuer.example', signInKind: 'preview',
      claims: { rstack_dev_actor: 'officer' },
    },
  })).toString('base64url')
  let signedOut = false
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/session/me') {
      if (signedOut) {
        response.writeHead(401, {
          'content-type': 'application/problem+json',
          'registry-session-answer': '1',
        }).end(JSON.stringify({
          type: sessionProblemType + 'expired', title: 'Sign-in expired', status: 401, code: 'session.expired',
        }))
        return
      }
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ claims: { rstack_dev_actor: 'officer' } }))
      return
    }
    response.writeHead(200, {
      'registry-call-pass': pass,
      'registry-call-id': callId,
      'registry-call-timeout': '9000',
      'registry-call-caller': caller,
      traceparent: '00-' + callId + '-' + '5'.repeat(16) + '-01',
      'x-envoy-auth-headers-to-remove': 'authorization',
    }).end()
  })
  const host = await listen(t, (_request, response) => response.writeHead(204).end())
  const root = await mkdtemp(join(tmpdir(), 'registry-session-function-preflight-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin, passCheckOrigin: sessionPeer.origin,
    actorProfiles: { applicant: 'permit-applicant', officer: 'permit-officer' },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', publicDirectory: root,
    application: host.origin, session,
    preview: {
      page: '/', functions: ['who'], actors: { applicant: { breg: {} }, officer: { breg: {} } },
      functionActors: { who: ['applicant'] },
    },
    functionProducts: { who: ['permits'] }, declarationDigest: 'd'.repeat(64),
  })
  t.after(() => gateway.close())
  const headers = { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' }

  const unknown = await fetch(gateway.origin + '/api/functions/missing', { headers })
  assert.equal(unknown.status, 404)
  assert.equal(sessionPeer.calls.length, 0, 'An unavailable function must not ask Session to admit a call.')

  const foreign = await fetch(gateway.origin + '/api/functions/who', {
    headers: { ...headers, origin: 'https://other.invalid' },
  })
  assert.equal(foreign.status, 403)
  assert.equal(sessionPeer.calls.length, 0, 'A foreign page must not ask Session to admit a call.')

  const wrongActor = await fetch(gateway.origin + '/api/functions/who', { headers })
  assert.equal(wrongActor.status, 403)
  assert.deepEqual(sessionPeer.calls.map(call => call.url), ['/session/me'])
  assert.equal(host.calls.length, 0)

  signedOut = true
  const expired = await fetch(gateway.origin + '/api/functions/who', { headers })
  assert.equal(expired.status, 401)
  assert.match(expired.headers.get('registry-call-id'), /^[0-9a-f]{32}$/u)
  assert.equal((await expired.json()).code, 'session.expired')
  assert.deepEqual(sessionPeer.calls.map(call => call.url), ['/session/me', '/session/me'])
  assert.equal(host.calls.length, 0)
})

test('a Session admission crossing a reload dispatches on the live function generation', async t => {
  const admitted = Promise.withResolvers()
  const admissionEntered = Promise.withResolvers()
  let checkNumber = 0
  const caller = Buffer.from(JSON.stringify({
    kind: 'person', via: 'page', person: {
      subject: 'applicant-subject', issuer: 'http://issuer.example', signInKind: 'preview',
      claims: { rstack_dev_actor: 'applicant' },
    },
  })).toString('base64url')
  const session = {
    actor: async () => ({ kind: 'actor', actor: 'applicant', profile: 'permit-applicant' }),
    check: async () => {
      admissionEntered.resolve()
      await admitted.promise
      const digit = String(++checkNumber)
      return { kind: 'allow', headers: new Headers({
        'registry-call-pass': 'rsp1_foreign2_' + digit.repeat(43),
        'registry-call-id': digit.repeat(32),
        'registry-call-timeout': '9000',
        'registry-call-caller': caller,
        traceparent: '00-' + digit.repeat(32) + '-' + digit.repeat(16) + '-01',
      }) }
    },
    release: async () => true,
  }
  const generation = id => ({
    id, leases: 0, declarationDigest: 'd'.repeat(64),
    policy: {
      functions: new Set(['who']), functionActors: new Map([['who', new Set(['applicant'])]]),
    },
    functionLimits: { who: { bodyBytes: 1024 } }, functionTimeouts: { who: 9000 },
    functionProducts: { who: ['permits'] }, functionServiceProducts: {},
  })
  const oldGeneration = generation(1)
  const nextGeneration = generation(2)
  let active = oldGeneration
  const live = new Set([oldGeneration])
  const held = []
  const generations = {
    current: () => active,
    hold(generation) {
      held.push(generation.id)
      generation.leases++
      return () => { generation.leases-- }
    },
    warn() {},
  }
  const host = await listen(t, (request, response) => {
    const id = Number(request.headers['x-registry-preview-generation'])
    const generation = [...live].find(candidate => candidate.id === id)
    if (generation === undefined) {
      response.writeHead(404).end()
      return
    }
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ generation: id }))
  })
  const root = await mkdtemp(join(tmpdir(), 'registry-session-generation-race-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', publicDirectory: root,
    application: host.origin, session, generations,
    preview: {
      page: '/', functions: ['who'], actors: { applicant: { breg: {} } }, functionActors: { who: ['applicant'] },
    },
    functionProducts: { who: ['permits'] }, declarationDigest: 'd'.repeat(64),
  })
  t.after(() => gateway.close())
  const headers = { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' }

  const crossing = fetch(gateway.origin + '/api/functions/who', { headers, signal: AbortSignal.timeout(livenessLimit) })
  await Promise.race([admissionEntered.promise, crossing.then(() => assert.fail('The call did not reach Session admission.'))])
  active = nextGeneration
  live.delete(oldGeneration)
  live.add(nextGeneration)
  admitted.resolve()

  const accepted = await crossing
  assert.equal(accepted.status, 200)
  assert.deepEqual(await accepted.json(), { generation: 2 })
  const subsequent = await fetch(gateway.origin + '/api/functions/who', { headers, signal: AbortSignal.timeout(livenessLimit) })
  assert.equal(subsequent.status, 200)
  assert.deepEqual(await subsequent.json(), { generation: 2 })
  assert.deepEqual(held, [2, 2])
})

test('an upload refusal releases the Session pass before the next admission', async t => {
  const callId = '6'.repeat(32)
  const pass = 'rsp1_foreign2_' + 'C'.repeat(43)
  const caller = Buffer.from(JSON.stringify({
    kind: 'person', via: 'page', person: {
      subject: 'applicant-subject', issuer: 'http://issuer.example', signInKind: 'preview',
      claims: { rstack_dev_actor: 'applicant' },
    },
  })).toString('base64url')
  let live = false
  let admitted
  const firstAdmission = new Promise(resolve => { admitted = resolve })
  const releaseStatuses = []
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ claims: { rstack_dev_actor: 'applicant' } }))
      return
    }
    if (request.url === '/pass/registry-call-pass') {
      assert.equal(request.method, 'DELETE')
      assert.equal(request.headers.authorization, 'Bearer ' + pass)
      releaseStatuses.push(request.headers['registry-function-status'])
      live = false
      response.writeHead(204).end()
      return
    }
    assert.equal(request.url, '/check/api/functions/who')
    if (live) {
      response.writeHead(503, {
        'content-type': 'application/problem+json', 'registry-session-answer': '1', 'retry-after': '1',
      }).end(JSON.stringify({
        type: sessionProblemType + 'busy', title: 'Busy', status: 503, code: 'session.busy',
      }))
      return
    }
    live = true
    admitted?.()
    admitted = undefined
    response.writeHead(200, {
      'registry-call-pass': pass,
      'registry-call-id': callId,
      'registry-call-timeout': '9000',
      'registry-call-caller': caller,
      traceparent: '00-' + callId + '-' + '7'.repeat(16) + '-01',
      'x-envoy-auth-headers-to-remove': 'authorization',
    }).end()
  })
  const host = await listen(t, (_request, response) => response.writeHead(204).end())
  const root = await mkdtemp(join(tmpdir(), 'registry-session-function-upload-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin, passCheckOrigin: sessionPeer.origin,
    actorProfiles: { applicant: 'permit-applicant' },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', publicDirectory: root,
    application: host.origin, session,
    preview: {
      page: '/', functions: ['who'], actors: { applicant: { breg: {} } }, functionActors: { who: ['applicant'] },
    },
    functionProducts: { who: ['permits'] }, functionLimits: { who: { bodyBytes: 1 } },
    declarationDigest: 'd'.repeat(64),
  })
  t.after(() => gateway.close())
  const headers = { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' }

  const disconnected = httpRequest(gateway.origin + '/api/functions/who', {
    method: 'POST', headers: { ...headers, 'content-length': '2' },
  })
  const disconnectedAnswer = new Promise(resolve => disconnected.once('error', resolve))
  disconnected.write('x')
  await firstAdmission
  disconnected.destroy()
  await disconnectedAnswer
  await eventually(() => releaseStatuses.length > 0, 'The disconnected call did not release its pass.')

  for (let attempt = 0; attempt < 2; attempt++) {
    const answer = await fetch(gateway.origin + '/api/functions/who', { method: 'POST', headers, body: 'xx' })
    assert.equal(answer.status, 413)
    assert.equal((await answer.json()).code, 'function.body-too-large')
  }
  assert.equal(sessionPeer.calls.filter(call => call.url === '/check/api/functions/who').length, 3)
  assert.equal(sessionPeer.calls.filter(call => call.url === '/pass/registry-call-pass').length, 3)
  assert.deepEqual(releaseStatuses, ['502', '413', '413'])
  assert.equal(host.calls.length, 0)
})

test('foreign Session passes use the pass door while local machine service passes stay local', async t => {
  const actorPayload = Buffer.from(JSON.stringify({ rstack_dev_actor: 'applicant' })).toString('base64url')
  const access = 'Bearer e30.' + actorPayload + '.signature'
  const serviceAccess = claims => 'Bearer e30.' + Buffer.from(JSON.stringify(claims)).toString('base64url') + '.signature'
  const client = 'permits-functions-writer'
  const serviceBearer = serviceAccess({ client_id: client })
  let checkedServiceBearer = serviceBearer
  const foreign = 'rsp1_foreign2_' + 'A'.repeat(43)
  const passCalls = []
  const sessionPeer = await listen(t, (request, response, call) => {
    if (request.url.startsWith('/check/registry/')) {
      response.writeHead(200, {
        authorization: access, 'x-envoy-auth-headers-to-remove': 'cookie,authorization',
      }).end()
      return
    }
    if (request.url.startsWith('/check/')) {
      response.writeHead(200, {
        'registry-call-pass': foreign,
        'registry-call-id': '1'.repeat(32),
        'registry-call-timeout': '30000',
        'registry-call-caller': 'eyJraW5kIjoicGVyc29uIn0',
        traceparent: '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01',
        'x-envoy-auth-headers-to-remove': 'cookie,authorization',
      }).end()
      return
    }
    passCalls.push(call)
    if (request.url.endsWith('?deny')) {
      response.writeHead(403).end()
      return
    }
    response.writeHead(200, {
      authorization: call.headers[functionDoorHeaders.authority] === 'service' ? checkedServiceBearer : access,
      traceparent: '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01',
      'x-envoy-auth-headers-to-remove': 'cookie,registry-function-authority,registry-declaration-digest,registry-bundle-digest',
    }).end()
  })
  const product = await listen(t, (_request, response) => response.writeHead(204).end())
  const privateProduct = await listen(t, (_request, response) => response.writeHead(204).end())
  const serviceProducts = {
    permits: { runtimeId: 'permit-runtime', origin: product.origin, clientProfiles: { [client]: 'permit-writer' } },
    private: { runtimeId: 'private-runtime', origin: privateProduct.origin, clientProfiles: { [client]: null } },
  }
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin, passCheckOrigin: sessionPeer.origin,
    actorProfiles: { applicant: 'permit-applicant' },
    products: { 'permit-runtime': { origin: product.origin, actorProfiles: { applicant: 'permit-applicant' } } },
    serviceProducts,
  })
  const root = await mkdtemp(join(tmpdir(), 'registry-session-service-products-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const callerProducts = { 'permit-runtime': { origin: product.origin, kind: 'breg' } }
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permit-runtime', publicDirectory: root,
    session, sessionProducts: callerProducts,
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => gateway.close())
  for (const reference of ['private', 'private-runtime']) {
    assert.equal((await fetch(gateway.origin + '/registry/' + reference + '/v1/assertions', {
      headers: { 'registry-client': 'page' },
    })).status, 404)
  }
  assert.equal(privateProduct.calls.length, 0)
  assert.equal((await session.check({
    method: 'GET', target: '/api/functions/read', headers: new Headers(),
  })).kind, 'allow')
  const passes = createCallPasses()
  const listener = await startCallListener({
    passes,
    foreign: createSessionPassForwarder({
      session,
      products: callerProducts,
      aliases: new Map([['permits', 'permit-runtime']]),
      serviceProducts: {
        permits: { origin: product.origin, kind: 'breg' }, private: { origin: privateProduct.origin, kind: 'evidence' },
      },
    }),
  })
  t.after(() => listener.close())
  const headers = {
    authorization: 'Bearer ' + foreign,
    [functionDoorHeaders.authority]: 'caller',
    [functionDoorHeaders.declarationDigest]: 'd'.repeat(64),
    [functionDoorHeaders.bundleDigest]: 'b'.repeat(64),
    'rstack-dev-actor': 'officer',
  }
  const target = '/products/permits/v1/records/permits?literal=%2F'
  const allowed = await fetch(listener.origin + target, { headers })
  assert.equal(allowed.status, 204)
  assert.deepEqual(passCalls.map(call => call.url), ['/pass' + target])
  assert.deepEqual(product.calls.map(call => [call.url, call.headers.authorization, call.headers['registry-function-authority']]), [
    ['/v1/records/permits?literal=%2F&accessProfile=permit-applicant', access, undefined],
  ])
  const serviceHeaders = { ...headers, [functionDoorHeaders.authority]: 'service' }
  assert.equal((await fetch(listener.origin + target, { headers: serviceHeaders })).status, 204)
  assert.deepEqual(product.calls.map(call => [call.url, call.headers.authorization]).slice(1), [
    ['/v1/records/permits?literal=%2F&accessProfile=permit-writer', serviceBearer],
  ])
  const privatePath = '/products/private/v1/assertions'
  assert.equal((await fetch(listener.origin + privatePath, {
    method: 'POST', headers: serviceHeaders, body: '{}',
  })).status, 204)
  assert.deepEqual(privateProduct.calls.map(call => [call.url, call.headers.authorization, call.headers['content-length'], call.body]), [
    ['/v1/assertions', serviceBearer, '2', '{}'],
  ])
  assert.equal((await fetch(listener.origin + privatePath, { headers })).status, 403)
  for (const denied of [
    '/products/private-runtime/v1/assertions', privatePath + '?accessProfile=caller',
    target + '&accessProfile=permit-applicant', privatePath + '?deny',
  ]) {
    assert.equal((await fetch(listener.origin + denied, { headers: serviceHeaders })).status, 403, denied)
  }
  for (const claims of [
    { rstack_dev_actor: 'applicant' }, { client_id: 'other-functions-writer' }, { azp: client, client_id: 'other-client' },
  ]) {
    checkedServiceBearer = serviceAccess(claims)
    assert.equal((await fetch(listener.origin + target, { headers: serviceHeaders })).status, 403)
  }
  assert.equal(product.calls.length, 2)
  assert.equal(privateProduct.calls.length, 1)
  const checkCount = passCalls.length

  let localForwarded = false
  const local = passes.mint({
    owner: 'machine', functionName: 'publish', callId: '3'.repeat(32), deadline: performance.now() + 60_000,
    products: [], serviceProducts: ['permits'], declarationDigest: 'd'.repeat(64),
    forward: async (_request, response) => { localForwarded = true; response.writeHead(204).end() },
  })
  const localAnswer = await fetch(listener.origin + '/products/permits/v1/records/permits', {
    headers: {
      authorization: 'Bearer ' + local,
      [functionDoorHeaders.authority]: 'service',
      [functionDoorHeaders.declarationDigest]: 'd'.repeat(64),
      [functionDoorHeaders.bundleDigest]: 'b'.repeat(64),
    },
  })
  assert.equal(localAnswer.status, 204)
  assert.equal(localForwarded, true)
  assert.equal(passCalls.length, checkCount)
})

test('Session route-checks live WebSockets and refuses private or invalid paths before the dev UI', { timeout: livenessLimit }, async t => {
  const sessionPeer = await listen(t, (request, response) => {
    if (['/check/?token=unsigned', '/check/?token=reviewer'].includes(request.url)) {
      if (request.headers.cookie !== sessionCookie) {
        response.writeHead(401, { 'registry-session-answer': '1' }).end()
        return
      }
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-source-authorization',
      }).end()
      return
    }
    if (['/check/?token=native', '/check/?token=proxied'].includes(request.url)) {
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-source-authorization',
      }).end()
      return
    }
    response.writeHead(403, { 'registry-session-answer': '1' }).end()
  })
  const upgrades = []
  const uiServer = createServer()
  uiServer.on('upgrade', (request, socket) => {
    upgrades.push(request)
    const accept = createHash('sha1').update(request.headers['sec-websocket-key']
      + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.end('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'
      + 'Sec-WebSocket-Accept: ' + accept + '\r\nSec-WebSocket-Protocol: vite-hmr\r\n\r\n')
  })
  await new Promise(resolve => uiServer.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => uiServer.close(resolve)))
  const uiOrigin = 'http://127.0.0.1:' + uiServer.address().port
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin,
    actorProfiles: { applicant: 'permit-applicant' },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', devUiUrl: new URL(uiOrigin), session,
    sessionPages: ['/', '/review.html', '/apply/'], privateSourceRelay: true,
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => gateway.close())
  const native = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', devUiUrl: new URL(uiOrigin), session,
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => native.close())
  const publicOrigin = 'https://preview.example.test'
  const proxied = await startPreviewGateway({
    origin: null, publicOrigin, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9',
    devUiUrl: new URL(uiOrigin), session,
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => proxied.close())
  const upgrade = (upstream, path, cookie, protocol, origin = upstream, host = new URL(upstream).host) => new Promise((resolve, reject) => {
    const request = httpRequest(upstream + path, { headers: {
      host, connection: 'Upgrade', upgrade: 'websocket', origin, ...(cookie && { cookie }),
      authorization: 'Bearer browser-forged',
      'sec-websocket-key': randomBytes(16).toString('base64'), 'sec-websocket-version': '13',
      ...(protocol && { 'sec-websocket-protocol': protocol }),
    } })
    request.once('upgrade', (response, socket) => {
      socket.destroy()
      resolve({ status: response.statusCode, protocol: response.headers['sec-websocket-protocol'] })
    })
    request.once('response', response => { response.resume(); resolve({ status: response.statusCode }) })
    request.once('error', reject).end()
  })
  assert.equal((await upgrade(gateway.origin, '/?token=unsigned', undefined, 'vite-hmr')).status, 401)
  assert.equal(upgrades.length, 0)
  assert.deepEqual(await upgrade(gateway.origin, '/?token=reviewer', sessionCookie, 'vite-hmr'), { status: 101, protocol: 'vite-hmr' })
  assert.equal((await upgrade(gateway.origin, '/socket', sessionCookie)).status, 403)
  assert.equal((await upgrade(gateway.origin, '/hmr', sessionCookie, 'vite-hmr')).status, 403)
  assert.equal((await upgrade(gateway.origin, '/apply/hmr', sessionCookie, 'vite-hmr')).status, 403)
  assert.equal((await upgrade(gateway.origin, '/session/me', sessionCookie, 'vite-hmr')).status, 403)
  assert.equal((await upgrade(gateway.origin, '/registry-call-pass', sessionCookie, 'vite-hmr')).status, 403)
  assert.equal((await upgrade(gateway.origin, '/registry-call-pass/other', sessionCookie, 'vite-hmr')).status, 403)
  assert.equal((await upgrade(gateway.origin, '/source/v1/records', sessionCookie, 'vite-hmr')).status, 403)
  assert.equal((await upgrade(gateway.origin, '/src/%invalid', sessionCookie, 'vite-hmr')).status, 403)
  assert.deepEqual(await upgrade(native.origin, '/?token=native', sessionCookie, 'vite-hmr'), { status: 101, protocol: 'vite-hmr' })
  assert.deepEqual(await upgrade(proxied.origin, '/?token=proxied', sessionCookie, 'vite-hmr', publicOrigin, 'preview.example.test'), { status: 101, protocol: 'vite-hmr' })
  assert.equal((await upgrade(proxied.origin, '/', sessionCookie, 'vite-hmr', proxied.origin, 'preview.example.test')).status, 403)
  assert.equal((await upgrade(proxied.origin, '/', sessionCookie, 'vite-hmr', publicOrigin, 'foreign.example.test')).status, 403)
  assert.deepEqual(sessionPeer.calls.map(call => [call.url, call.headers.cookie, call.headers.authorization]), [
    ['/check/?token=unsigned', undefined, undefined], ['/check/?token=reviewer', sessionCookie, undefined],
    ['/check/socket', sessionCookie, undefined], ['/check/hmr', sessionCookie, undefined],
    ['/check/apply/hmr', sessionCookie, undefined], ['/check/?token=native', sessionCookie, undefined],
    ['/check/?token=proxied', sessionCookie, undefined],
  ])
  assert.deepEqual(upgrades.map(request => request.url), ['/?token=reviewer', '/?token=native', '/?token=proxied'])
  for (const request of upgrades) {
    assert.equal(request.headers.cookie, undefined)
    assert.equal(request.headers.authorization, undefined)
    assert.equal(request.headers['sec-websocket-protocol'], 'vite-hmr')
  }
})

async function deadlineGateway(t, session, timeoutMs) {
  const host = await listen(t, (_request, response) => response.writeHead(204).end())
  const root = await mkdtemp(join(tmpdir(), 'registry-session-deadline-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', publicDirectory: root,
    application: host.origin, session,
    preview: {
      page: '/', functions: ['who'], actors: { applicant: { breg: {} } }, functionActors: { who: ['applicant'] },
    },
    functionProducts: { who: ['permits'] }, functionTimeouts: { who: timeoutMs },
    declarationDigest: 'd'.repeat(64),
  })
  t.after(() => gateway.close())
  const call = () => fetch(gateway.origin + '/api/functions/who', {
    headers: { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' },
  })
  return { host, call, origin: gateway.origin }
}

function admittedPageCall(callId, pass) {
  const caller = Buffer.from(JSON.stringify({
    kind: 'person', via: 'page', person: {
      subject: 'applicant-subject', issuer: 'https://issuer.example', signInKind: 'preview',
      claims: { rstack_dev_actor: 'applicant' },
    },
  })).toString('base64url')
  return { kind: 'allow', headers: new Headers({
    'registry-call-pass': pass,
    'registry-call-id': callId,
    'registry-call-timeout': '9000',
    'registry-call-caller': caller,
    traceparent: '00-' + callId + '-' + '7'.repeat(16) + '-01',
  }) }
}

const pause = milliseconds => delay(milliseconds, undefined, { ref: false })
// How long a held release keeps an answer that wrongly waits for it.
const releaseHold = livenessLimit / 2

test('a Session page function deadline starts when the gateway receives the call', { timeout: livenessLimit }, async t => {
  const deadlines = []
  const session = {
    actor: async (_request, _actors, options) => {
      deadlines.push(options?.deadline)
      await pause(150)
      return { kind: 'actor', actor: 'applicant', profile: 'permit-applicant' }
    },
    check: async (_request, options) => {
      deadlines.push(options?.deadline)
      await pause(150)
      return admittedPageCall('8'.repeat(32), 'rsp1_foreign2_' + 'H'.repeat(43))
    },
    release: async () => assert.fail('An admitted call that dispatched keeps its pass for the host'),
  }
  const started = performance.now()
  const { host, call } = await deadlineGateway(t, session, 9000)

  const answer = await call()

  assert.equal(answer.status, 204)
  assert.equal(host.calls.length, 1)
  const forwarded = Number(host.calls[0].headers['registry-call-timeout'])
  assert(forwarded >= 1 && forwarded <= 8700, String(forwarded))
  assert.equal(deadlines.length, 2)
  assert.equal(deadlines[0], deadlines[1])
  assert(deadlines[0] > started && deadlines[0] <= performance.now() + 8700, String(deadlines[0]))
})

test('an admitted Session pass is released when admission leaves no time to dispatch', { timeout: livenessLimit }, async t => {
  const callId = '9'.repeat(32)
  const pass = 'rsp1_foreign2_' + 'J'.repeat(43)
  const releases = []
  const releaseStarted = Promise.withResolvers()
  const finishRelease = Promise.withResolvers()
  const session = {
    actor: async () => ({ kind: 'actor', actor: 'applicant', profile: 'permit-applicant' }),
    // Session answers just after the call's deadline.
    check: async (_request, { deadline }) => {
      await pause(Math.ceil(deadline - performance.now()) + 5)
      return admittedPageCall(callId, pass)
    },
    release: async (released, status) => {
      releases.push([released, status])
      releaseStarted.resolve()
      await finishRelease.promise
      return true
    },
  }
  const { host, call } = await deadlineGateway(t, session, 1000)

  const response = call()
  await releaseStarted.promise
  const answer = await Promise.race([response, pause(releaseHold).then(() => null)])
  finishRelease.resolve()

  assert.ok(answer, 'The timeout response cannot wait for Session to release the pass.')
  assert.equal(answer.status, 504)
  assert.equal(answer.headers.get('registry-call-id'), callId)
  assert.equal(answer.headers.get('registry-function-outcome'), null)
  const problem = await answer.json()
  assert.equal(problem.code, 'function.timeout')
  assert.equal(problem.outcomeUnknown, false)
  assert.equal(host.calls.length, 0)
  assert.deepEqual(releases, [[pass, 504]])
})

test('a slow upload times out without waiting for Session pass release', { timeout: livenessLimit }, async t => {
  const callId = 'a'.repeat(32)
  const pass = 'rsp1_foreign2_' + 'K'.repeat(43)
  const releaseStarted = Promise.withResolvers()
  const finishRelease = Promise.withResolvers()
  const session = {
    actor: async () => ({ kind: 'actor', actor: 'applicant', profile: 'permit-applicant' }),
    check: async () => admittedPageCall(callId, pass),
    release: async (released, status) => {
      releaseStarted.resolve([released, status])
      await finishRelease.promise
      return true
    },
  }
  const { host, origin } = await deadlineGateway(t, session, 1000)
  const response = new Promise((resolve, reject) => {
    const upload = httpRequest(origin + '/api/functions/who', {
      method: 'POST', headers: { cookie: sessionCookie, origin, 'registry-client': 'page' },
    }, resolve)
    upload.once('error', reject)
    t.after(() => { upload.destroy() })
    upload.write('partial')
  })

  const release = await releaseStarted.promise
  const answer = await Promise.race([response, pause(releaseHold).then(() => null)])
  finishRelease.resolve()

  assert.ok(answer, 'The upload timeout cannot wait for Session to release the pass.')
  assert.equal(answer.statusCode, 504)
  assert.equal(answer.headers['registry-call-id'], callId)
  const chunks = []
  for await (const chunk of answer) chunks.push(chunk)
  const problem = JSON.parse(Buffer.concat(chunks).toString())
  assert.equal(problem.code, 'function.timeout')
  assert.equal(problem.outcomeUnknown, false)
  assert.equal(host.calls.length, 0)
  assert.deepEqual(release, [pass, 504])
})

test('Session admission that outlasts the page deadline answers the function timeout before its request cap', { timeout: livenessLimit }, async t => {
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ claims: { rstack_dev_actor: 'applicant' } }))
    }
    // The check never answers.
  })
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin, passCheckOrigin: sessionPeer.origin,
    actorProfiles: { applicant: 'permit-applicant' },
    timeoutMilliseconds: 15_000,
  })
  const { host, call } = await deadlineGateway(t, session, 1000)
  const started = performance.now()

  const answer = await call()

  assert(performance.now() - started < 10_000)
  assert.equal(answer.status, 504)
  assert.match(answer.headers.get('registry-call-id'), /^[0-9a-f]{32}$/u)
  const problem = await answer.json()
  assert.equal(problem.code, 'function.timeout')
  assert.equal(problem.outcomeUnknown, false)
  assert.equal(host.calls.length, 0)
  assert.deepEqual(sessionPeer.calls.map(entry => entry.url), ['/session/me', '/check/api/functions/who'])
})

test('live mixed-kind preview admits unrouted dev-server files for any signed-in kind while keeping routed, reserved and malformed refusals before the dev server', async t => {
  const applicantCookie = 'registry-session-' + runId + '=applicant'
  const reviewerCookie = 'registry-session-' + runId + '=reviewer'
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true }))
      return
    }
    const cookie = request.headers.cookie ?? ''
    const kind = cookie.includes(applicantCookie) ? 'applicant'
      : cookie.includes(reviewerCookie) ? 'reviewer' : null
    const path = request.url.slice('/check'.length).split('?', 1)[0]
    const allow = (path === '/' && kind === 'applicant')
      || ((path === '/review/' || path.startsWith('/review/')) && kind === 'reviewer')
    if (allow) {
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-source-authorization',
      }).end()
      return
    }
    const isRoute = path === '/' || path === '/review/' || path.startsWith('/review/')
    if (!isRoute) {
      response.writeHead(403, { 'registry-session-answer': '1', 'cache-control': 'no-store' }).end()
      return
    }
    response.writeHead(302, {
      location: '/session/sign-in?return=' + encodeURIComponent(request.url.slice('/check'.length)),
      'registry-session-answer': '1',
      'cache-control': 'no-store',
    }).end()
  })

  const devRequests = []
  const devUpgrades = []
  const devServer = createServer((request, response) => {
    devRequests.push({ method: request.method, url: request.url, ifNoneMatch: request.headers['if-none-match'] })
    if (request.headers['if-none-match'] === '"v1"') {
      response.writeHead(304, { etag: '"v1"' }).end()
      return
    }
    response.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', etag: '"v1"' })
      .end(request.method === 'HEAD' ? '' : 'dev:' + request.url)
  })
  devServer.on('upgrade', (request, socket) => {
    devUpgrades.push({ url: request.url, protocol: request.headers['sec-websocket-protocol'] })
    const accept = createHash('sha1').update(request.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'
      + 'Sec-WebSocket-Accept: ' + accept + '\r\nSec-WebSocket-Protocol: vite-hmr\r\n\r\n')
    socket.end()
  })
  await new Promise(resolve => devServer.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => devServer.close(resolve)))
  const devOrigin = 'http://127.0.0.1:' + devServer.address().port

  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin,
    checkOrigin: sessionPeer.origin,
    actorProfiles: { applicant: null, reviewer: null },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9',
    devUiUrl: new URL(devOrigin), session,
    sessionProducts: { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' } },
    sessionRoutes: [{ product: 'permits', prefix: '/registry/breg/', rewrite: '/', signIns: ['applicant'] }],
    sessionPages: [
      { prefix: '/', match: 'exact', signIn: 'applicant', public: false },
      { prefix: '/review/', match: 'prefix', signIn: 'reviewer', public: false },
    ],
    privateSourceRelay: true,
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} }, reviewer: { breg: {} } } },
  })
  t.after(() => gateway.close())

  const cookies = { applicant: applicantCookie, reviewer: reviewerCookie, anonymous: undefined }
  const send = (who, path, { method = 'GET', ifNoneMatch } = {}) => new Promise((resolve, reject) => {
    const headers = {}
    if (cookies[who]) headers.cookie = cookies[who]
    if (ifNoneMatch) headers['if-none-match'] = ifNoneMatch
    const req = httpRequest(gateway.origin, { method, path, headers }, res => {
      const chunks = []
      res.on('data', chunk => chunks.push(chunk))
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }))
    })
    req.on('error', reject).end()
  })
  const upgrade = (who, path) => new Promise((resolve, reject) => {
    const headers = {
      connection: 'Upgrade', upgrade: 'websocket', origin: gateway.origin,
      'sec-websocket-key': randomBytes(16).toString('base64'), 'sec-websocket-version': '13',
      'sec-websocket-protocol': 'vite-hmr',
    }
    if (cookies[who]) headers.cookie = cookies[who]
    const req = httpRequest(gateway.origin, { path, headers }, res => {
      res.resume()
      resolve({ status: res.statusCode })
    })
    req.on('upgrade', (res, socket) => {
      socket.destroy()
      resolve({ status: res.statusCode })
    })
    req.on('error', reject).end()
  })

  // Routed paths: owning kind succeeds, other kind and anonymous are refused with zero dev-server hits.
  for (const path of ['/', '/?view=home']) {
    assert.equal((await send('applicant', path)).status, 200, path)
    const before = devRequests.length
    for (const who of ['reviewer', 'anonymous']) {
      for (const ifNoneMatch of [undefined, '"v1"']) {
        const res = await send(who, path, { ifNoneMatch })
        assert.equal(res.status, 302, `${who} ${path}`)
      }
    }
    assert.equal(devRequests.length, before, `Refused ${path} reached the dev server`)
  }
  for (const path of ['/review/', '/review/index.html', '/%72eview/']) {
    assert.equal((await send('reviewer', path)).status, 200, path)
    const before = devRequests.length
    for (const who of ['applicant', 'anonymous']) {
      for (const ifNoneMatch of [undefined, '"v1"']) {
        const res = await send(who, path, { ifNoneMatch })
        assert.equal(res.status, 302, `${who} ${path}`)
      }
    }
    assert.equal(devRequests.length, before, `Refused ${path} reached the dev server`)
  }

  // Unrouted dev-server files: admitted for applicant and reviewer (GET, HEAD, 304); refused for anonymous with zero dev-server hits.
  const devFiles = [
    '/src/main.tsx', '/@vite/client', '/@fs/workspace/web/src/shared.ts',
    '/src/shared.ts?raw', '/node_modules/.vite/deps/chunk.js', '/package.json',
  ]
  for (const path of devFiles) {
    for (const who of ['applicant', 'reviewer']) {
      for (const method of ['GET', 'HEAD']) {
        const ok = await send(who, path, { method })
        assert.equal(ok.status, 200, `${who} ${method} ${path}`)
        const cached = await send(who, path, { method, ifNoneMatch: '"v1"' })
        assert.equal(cached.status, 304, `${who} ${method} 304 ${path}`)
      }
    }
    const before = devRequests.length
    for (const method of ['GET', 'HEAD']) {
      for (const ifNoneMatch of [undefined, '"v1"']) {
        const denied = await send('anonymous', path, { method, ifNoneMatch })
        assert.equal(denied.status, 302, `anonymous ${method} ${path}`)
        assert.equal(denied.headers.location, '/session/sign-in?return=%2F')
      }
    }
    assert.equal(devRequests.length, before, `Anonymous ${path} reached the dev server`)
  }

  // Refusals: path parameters, percent-encoded slashes, dot segments, and reserved paths must never reach the dev server.
  const beforeRefusals = devRequests.length
  const refusedPaths = [
    '/review;x/', '/review%3bx/', '/%2fsrc/main.tsx', '/src/%2Fmain.tsx',
    '/src/../package.json', '/review/../src/main.tsx', '/src/%2e%2e/package.json',
    '/%73ession/me', '/registry-call-pass', '/registry-call-pass/x',
    '/api/functions/demo', '/registry/breg/v1/records', '/_rstack/actor', '/source/v1/proposals',
  ]
  for (const who of ['applicant', 'reviewer', 'anonymous']) {
    const me = await send(who, '/session/me')
    assert.equal(me.status, 200)
    for (const path of refusedPaths) {
      const res = await send(who, path)
      assert.ok(res.status >= 400, `${who} ${path} should be refused, got ${res.status}`)
    }
  }
  assert.equal(devRequests.length, beforeRefusals, 'A refused or reserved path reached the dev server')

  // WebSocket upgrades: routed paths keep their kind; unrouted HMR path admits both kinds and refuses anonymous.
  assert.equal((await upgrade('applicant', '/')).status, 101)
  assert.equal((await upgrade('reviewer', '/review/')).status, 101)
  assert.equal((await upgrade('applicant', '/__vite_hmr?token=dev')).status, 101)
  assert.equal((await upgrade('reviewer', '/__vite_hmr?token=dev')).status, 101)
  const beforeRefusedUpgrades = devUpgrades.length
  assert.equal((await upgrade('reviewer', '/')).status, 302)
  assert.equal((await upgrade('anonymous', '/')).status, 302)
  assert.equal((await upgrade('applicant', '/review/')).status, 302)
  assert.equal((await upgrade('anonymous', '/__vite_hmr?token=dev')).status, 302)
  for (const path of [
    '/review;x/', '/%2fhmr', '/../hmr', '/session/ws', '/registry-call-pass',
    '/api/functions/demo', '/registry/breg/v1/records', '/_rstack/ws', '/source/v1/proposals',
  ]) {
    for (const who of ['applicant', 'reviewer', 'anonymous']) {
      assert.equal((await upgrade(who, path)).status, 403, `${who} upgrade ${path}`)
    }
  }
  assert.equal(devUpgrades.length, beforeRefusedUpgrades, 'A refused upgrade reached the dev server')
})

test('live preview with a public page admits unrouted dev-server files anonymously while keeping signed pages protected', async t => {
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/check/public/' || request.url.startsWith('/check/public/')) {
      response.writeHead(200, {
        'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-source-authorization',
      }).end()
      return
    }
    response.writeHead(302, {
      location: '/session/sign-in?return=' + encodeURIComponent(request.url.slice('/check'.length)),
      'registry-session-answer': '1',
      'cache-control': 'no-store',
    }).end()
  })
  const devRequests = []
  const devServer = createServer((request, response) => {
    devRequests.push(request.url)
    response.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' }).end('ok')
  })
  devServer.on('upgrade', (_request, socket) => {
    const accept = createHash('sha1').update(_request.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'
      + 'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n')
    socket.end()
  })
  await new Promise(resolve => devServer.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => devServer.close(resolve)))
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin,
    actorProfiles: { reviewer: null },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9',
    devUiUrl: new URL('http://127.0.0.1:' + devServer.address().port), session,
    sessionProducts: { permits: { origin: 'http://127.0.0.1:9', kind: 'breg' } },
    sessionPages: [
      { prefix: '/public/', match: 'prefix', signIn: null, public: true },
      { prefix: '/review/', match: 'prefix', signIn: 'reviewer', public: false },
    ],
    preview: { page: '/public/index.html', functions: [], actors: { reviewer: { breg: {} } } },
  })
  t.after(() => gateway.close())

  assert.equal((await fetch(gateway.origin + '/@vite/client', { redirect: 'manual' })).status, 200)
  assert.equal((await fetch(gateway.origin + '/src/main.tsx', { redirect: 'manual' })).status, 200)
  const before = devRequests.length
  assert.equal((await fetch(gateway.origin + '/review/', { redirect: 'manual' })).status, 302)
  assert.equal(devRequests.length, before, 'Anonymous /review/ reached the dev server')
})

function contextHeadersOf(headers) {
  const read = name => headers instanceof Headers ? headers.get(name) : headers[name] ?? null
  return [read('txn-token'), read('registry-acting-for'), read('registry-acting-for-actor')]
}

const callerContextMarkers = {
  'txn-token': 'caller-txn-marker',
  'registry-acting-for': 'caller-party-marker',
  'registry-acting-for-actor': 'caller-actor-marker',
}
const sessionProblemHeaders = {
  'cache-control': 'no-store',
  'content-type': 'application/problem+json',
  'registry-session-answer': '1',
}
const applicantActorBearer = 'Bearer e30.' + Buffer.from(JSON.stringify({ rstack_dev_actor: 'applicant' })).toString('base64url') + '.signature'
const applicantPersonCaller = Buffer.from(JSON.stringify({
  kind: 'person', via: 'page', person: {
    subject: 'applicant-subject', issuer: 'http://issuer.example', signInKind: 'preview',
    claims: { rstack_dev_actor: 'applicant' },
  },
})).toString('base64url')

const hasContextHeader = headers => Object.keys(callerContextMarkers).some(name => Object.hasOwn(headers, name))

async function tempPageDirectory(t, prefix) {
  const root = await mkdtemp(join(tmpdir(), prefix))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  return root
}

function writeSessionRefused(response) {
  response.writeHead(403, sessionProblemHeaders).end(JSON.stringify({
    type: sessionProblemType + 'refused', title: 'Forbidden', status: 403, code: 'session.refused',
  }))
}

async function assertContextRefusal(response, { status, callId, wwwAuthenticate = null, head = false }) {
  assert.equal(response.status, status)
  assert.equal(response.headers.get('registry-session-answer'), '1')
  assert.equal(response.headers.get('cache-control'), 'no-store')
  assert.equal(response.headers.get('www-authenticate'), wwwAuthenticate)
  if (callId) assert.match(response.headers.get('registry-call-id') ?? '', /^[0-9a-f]{32}$/u)
  else assert.equal(response.headers.get('registry-call-id'), null)
  assert.deepEqual(contextHeadersOf(response.headers), [null, null, null])
  if (head) {
    assert.equal((await response.arrayBuffer()).byteLength, 0)
  } else {
    assert.equal(response.headers.get('content-type'), 'application/problem+json')
    assert.deepEqual(await response.json(), {
      type: sessionProblemType + 'refused', title: 'Forbidden', status, code: 'session.refused',
    })
  }
}

test('direct Session product calls carry allowed Session context headers on normal and authored routes without leaking', async t => {
  const actingForUnsupportedType = 'https://id.registrystack.org/problems/registry-platform/acting-for/unsupported'
  let mode = 'party'
  const sessionPeer = await listen(t, (request, response) => {
    if (hasContextHeader(request.headers)) {
      writeSessionRefused(response)
      return
    }
    if (mode === 'unsupported') {
      response.writeHead(403, sessionProblemHeaders).end(JSON.stringify({
        type: actingForUnsupportedType, title: 'Acting for is unsupported', status: 403, code: 'acting-for.unsupported',
      }))
      return
    }
    const authored = request.url.startsWith('/check/_staff/')
    if (mode === 'ordinary') {
      response.writeHead(200, {
        authorization: applicantActorBearer,
        'x-envoy-auth-headers-to-remove': 'cookie,registry-source-authorization,registry-acting-for,registry-acting-for-actor,txn-token',
      }).end()
      return
    }
    response.writeHead(200, {
      authorization: applicantActorBearer,
      'txn-token': authored ? 'session-authored-txn-marker' : 'session-direct-txn-marker',
      'registry-acting-for': authored ? 'session-authored-party-marker' : 'session-direct-party-marker',
      'registry-acting-for-actor': 'session-forged-actor-marker',
      'x-session-extra': 'unchecked-extra-marker',
      'x-envoy-auth-headers-to-remove': 'cookie,registry-source-authorization,registry-acting-for-actor',
    }).end()
  })
  const product = await listen(t, (_request, response) => {
    response.writeHead(200, {
      'content-type': 'application/json',
      'txn-token': 'product-echo-txn-marker',
      'registry-acting-for': 'product-echo-party-marker',
      'registry-acting-for-actor': 'product-echo-actor-marker',
    }).end('{}')
  })
  const staticFiles = new Map([['/index.html', { type: 'text/html; charset=utf-8', data: Buffer.from('<p>Page</p>') }]])
  const actorProfiles = { applicant: 'permit-applicant' }
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin,
    checkOrigin: sessionPeer.origin,
    actorProfiles,
    products: { permits: { origin: product.origin, actorProfiles } },
  })
  const baseOptions = {
    origin: null, port: 0, productId: 'permits', breg: product.origin,
    generations: { current: () => ({ id: 1, staticFiles }) },
    session,
    sessionProducts: { permits: { origin: product.origin, kind: 'breg' } },
    preview: { page: '/', functions: [], actors: { applicant: { breg: { get: ['/v1/records/permits', '/v1/acting-for/parties'] } } } },
  }
  const normalGateway = await startPreviewGateway(baseOptions)
  t.after(() => normalGateway.close())
  const authoredGateway = await startPreviewGateway({
    ...baseOptions,
    sessionRoutes: [{ product: 'permits', prefix: '/_staff/', rewrite: '/v1/records/' }],
    sessionPages: ['/'],
  })
  t.after(() => authoredGateway.close())

  const pageHeaders = { cookie: sessionCookie, 'registry-client': 'page' }

  // Normal direct product route with party context.
  const direct = await fetch(normalGateway.origin + '/registry/permits/v1/records/permits?limit=5', { headers: pageHeaders })
  assert.equal(direct.status, 200)
  assert.deepEqual(contextHeadersOf(direct.headers), [null, null, null])
  assert.equal(product.calls.length, 1)
  assert.equal(product.calls[0].url, '/v1/records/permits?limit=5&accessProfile=permit-applicant')
  assert.equal(product.calls[0].headers.authorization, applicantActorBearer)
  assert.deepEqual(contextHeadersOf(product.calls[0].headers), ['session-direct-txn-marker', 'session-direct-party-marker', null])
  assert.equal(product.calls[0].headers['x-session-extra'], undefined)

  // Authored direct module route with party context.
  const authored = await fetch(authoredGateway.origin + '/_staff/permits?limit=5', { headers: pageHeaders })
  assert.equal(authored.status, 200)
  assert.deepEqual(contextHeadersOf(authored.headers), [null, null, null])
  assert.equal(product.calls.length, 2)
  assert.equal(product.calls[1].url, '/v1/records/permits?limit=5&accessProfile=permit-applicant')
  assert.equal(product.calls[1].headers.authorization, applicantActorBearer)
  assert.deepEqual(contextHeadersOf(product.calls[1].headers), ['session-authored-txn-marker', 'session-authored-party-marker', null])
  assert.equal(product.calls[1].headers['x-session-extra'], undefined)

  // Ordinary direct calls without party remain unchanged.
  mode = 'ordinary'
  assert.equal((await fetch(normalGateway.origin + '/registry/permits/v1/records/permits', { headers: pageHeaders })).status, 200)
  assert.equal((await fetch(authoredGateway.origin + '/_staff/permits', { headers: pageHeaders })).status, 200)
  assert.equal(product.calls.length, 4)
  assert.equal(product.calls[2].url, '/v1/records/permits?accessProfile=permit-applicant')
  assert.deepEqual(contextHeadersOf(product.calls[2].headers), [null, null, null])
  assert.deepEqual(contextHeadersOf(product.calls[3].headers), [null, null, null])

  // Caller-supplied context headers and acting-for.unsupported refuse before any product hop.
  await assertContextRefusal(await fetch(normalGateway.origin + '/registry/permits/v1/records/permits', {
    headers: { ...pageHeaders, ...callerContextMarkers },
  }), { status: 403, callId: false })
  await assertContextRefusal(await fetch(authoredGateway.origin + '/_staff/permits', {
    headers: { ...pageHeaders, 'txn-token': 'caller-txn-marker' },
  }), { status: 403, callId: false })

  mode = 'unsupported'
  const unsupported = await fetch(normalGateway.origin + '/registry/permits/v1/records/permits', { headers: pageHeaders })
  assert.equal(unsupported.status, 403)
  assert.equal(unsupported.headers.get('registry-session-answer'), '1')
  assert.equal((await unsupported.json()).code, 'acting-for.unsupported')
  assert.equal(product.calls.length, 4)

  // A stubbed Session allow carrying actor or unrelated checked headers never blindly passes them through.
  const stubSession = {
    async check() {
      return {
        kind: 'allow',
        headers: new Headers({
          authorization: applicantActorBearer,
          'txn-token': 'stub-txn-marker',
          'registry-acting-for': 'stub-party-marker',
          'registry-acting-for-actor': 'stub-actor-marker',
          'x-checked-extra': 'stub-extra-marker',
        }),
      }
    },
    accessActor() {
      return { actor: 'applicant', profile: 'permit-applicant' }
    },
  }
  const stubGateway = await startPreviewGateway({ ...baseOptions, session: stubSession })
  t.after(() => stubGateway.close())
  assert.equal((await fetch(stubGateway.origin + '/registry/permits/v1/records/permits', { headers: pageHeaders })).status, 200)
  assert.equal(product.calls.length, 5)
  assert.deepEqual(contextHeadersOf(product.calls[4].headers), ['stub-txn-marker', 'stub-party-marker', null])
  assert.equal(product.calls[4].headers['x-checked-extra'], undefined)

  await t.test('direct preview preserves BReg parties pagination without adding accessProfile', async () => {
    mode = 'ordinary'
    const before = product.calls.length
    const path = '/v1/acting-for/parties?limit=5&cursor=next_page'
    const url = normalGateway.origin + '/registry/permits' + path
    assert.equal((await fetch(url + '&accessProfile=other', { headers: pageHeaders })).status, 403)
    assert.equal(product.calls.length, before)
    assert.equal((await fetch(url, { headers: pageHeaders })).status, 200)
    assert.equal(sessionPeer.calls.at(-1).url, '/check/registry/permits' + path)
    assert.equal(product.calls.length, before + 1)
    const call = product.calls.at(-1)
    assert.equal(call.method, 'GET')
    assert.equal(call.headers.authorization, applicantActorBearer)
    assert.equal(call.url, path)
  })
})

test('call context headers never reach function hosts, public functions, or product-unrelated preview routes', async t => {
  const callId = '2'.repeat(32)
  const pass = 'rsp1_foreign2_' + 'M'.repeat(43)
  const publicCaller = Buffer.from(JSON.stringify({ kind: 'public', via: 'public' })).toString('base64url')
  let refuseContext = true
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/session/me') {
      response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        claims: { rstack_dev_actor: 'applicant' },
      }))
      return
    }
    if (refuseContext && hasContextHeader(request.headers)) {
      writeSessionRefused(response)
      return
    }
    if (request.url.startsWith('/check/api/functions/')) {
      const isPublic = request.url.endsWith('/search')
      response.writeHead(200, {
        'registry-call-pass': pass,
        'registry-call-id': callId,
        'registry-call-timeout': '9000',
        'registry-call-caller': isPublic ? publicCaller : applicantPersonCaller,
        traceparent: '00-' + callId + '-' + '3'.repeat(16) + '-01',
        'txn-token': 'unexpected-function-txn-marker',
        'registry-acting-for': 'unexpected-function-party-marker',
        'registry-acting-for-actor': 'unexpected-function-actor-marker',
        'x-envoy-auth-headers-to-remove': 'cookie,authorization',
      }).end()
      return
    }
    response.writeHead(200, {
      'txn-token': 'unexpected-page-txn-marker',
      'registry-acting-for': 'unexpected-page-party-marker',
      'x-envoy-auth-headers-to-remove': 'cookie,authorization',
    }).end()
  })
  const host = await listen(t, (_request, response) => response.writeHead(204).end())
  const devUi = await listen(t, (_request, response) => response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end('<p>dev</p>'))
  const root = await tempPageDirectory(t, 'registry-session-context-isolation-')
  const staticFiles = new Map([['/index.html', { type: 'text/html; charset=utf-8', data: Buffer.from('<p>Page</p>') }]])
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin,
    checkOrigin: sessionPeer.origin,
    passCheckOrigin: sessionPeer.origin,
    actorProfiles: { applicant: 'permit-applicant' },
  })
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: host.origin,
    application: host.origin, session, publicDirectory: root,
    preview: {
      page: '/', functions: ['who', 'search'], publicFunctions: ['search'],
      actors: { applicant: { breg: {} } }, functionActors: { who: ['applicant'] },
    },
    functionProducts: { who: ['permits'] }, declarationDigest: 'd'.repeat(64),
  })
  t.after(() => gateway.close())

  const pageHeaders = { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' }

  // Real Session refuses caller context headers on signed and public functions with zero host hops.
  await assertContextRefusal(await fetch(gateway.origin + '/api/functions/who', {
    headers: { ...pageHeaders, ...callerContextMarkers },
  }), { status: 403, callId: true })
  assert.equal((await fetch(gateway.origin + '/api/functions/search', { headers: { ...callerContextMarkers } })).status, 403)
  assert.equal(host.calls.length, 0)

  // Even when a permissive peer allows, peer or (for public/local) caller context headers never reach the function host or browser.
  refuseContext = false
  const pageFn = await fetch(gateway.origin + '/api/functions/who', { headers: pageHeaders })
  assert.equal(pageFn.status, 204)
  assert.deepEqual(contextHeadersOf(pageFn.headers), [null, null, null])
  const publicFn = await fetch(gateway.origin + '/api/functions/search', { headers: { ...callerContextMarkers } })
  assert.equal(publicFn.status, 204)
  assert.deepEqual(contextHeadersOf(publicFn.headers), [null, null, null])
  assert.equal(host.calls.length, 2)
  assert.deepEqual(contextHeadersOf(host.calls[0].headers), [null, null, null])
  assert.deepEqual(contextHeadersOf(host.calls[1].headers), [null, null, null])

  // Product-unrelated routes (/session/me, static page, events, dev UI) never forward or echo context headers.
  const me = await fetch(gateway.origin + '/session/me', { headers: { cookie: sessionCookie, ...callerContextMarkers } })
  assert.equal(me.status, 200)
  assert.deepEqual(contextHeadersOf(sessionPeer.calls.at(-1).headers), [null, null, null])
  const page = await fetch(gateway.origin + '/', { headers: { cookie: sessionCookie, ...callerContextMarkers } })
  assert.equal(page.status, 200)
  assert.deepEqual(contextHeadersOf(page.headers), [null, null, null])

  const builtGateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: host.origin, session,
    generations: { current: () => ({ id: 1, staticFiles }) },
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => builtGateway.close())
  const events = await fetch(builtGateway.origin + '/_rstack/events', {
    headers: { cookie: sessionCookie, origin: builtGateway.origin, 'registry-client': 'page', ...callerContextMarkers },
  })
  assert.equal(events.status, 200)
  assert.deepEqual(contextHeadersOf(events.headers), [null, null, null])

  const liveGateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: host.origin,
    devUiUrl: new URL(devUi.origin), session,
    sessionProducts: { permits: { origin: host.origin, kind: 'breg' } },
    preview: { page: '/', functions: [], actors: { applicant: { breg: {} } } },
  })
  t.after(() => liveGateway.close())
  assert.equal((await fetch(liveGateway.origin + '/', { headers: { cookie: sessionCookie, ...callerContextMarkers } })).status, 200)
  assert.equal(devUi.calls.length, 1)
  assert.deepEqual(contextHeadersOf(devUi.calls[0].headers), [null, null, null])
  assert.equal(host.calls.length, 2)
})

test('Session-backed private page functions refuse caller context headers before actor lookup', async t => {
  const callId = '3'.repeat(32)
  const pass = 'rsp1_foreign2_' + 'N'.repeat(43)
  const sessionPeer = await listen(t, (request, response) => {
    if (request.url === '/session/me') {
      if (request.headers.cookie === undefined) {
        response.writeHead(401, sessionProblemHeaders).end(JSON.stringify({
          type: sessionProblemType + 'expired', title: 'Sign-in expired', status: 401, code: 'session.expired',
        }))
        return
      }
      response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        signIn: 'preview', claims: { rstack_dev_actor: 'applicant' },
      }))
      return
    }
    if (request.url === '/check/service/records/') {
      response.writeHead(200, {
        authorization: applicantActorBearer,
        'x-envoy-auth-headers-to-remove': 'cookie',
      }).end()
      return
    }
    assert.equal(request.url, '/check/api/functions/who')
    response.writeHead(200, {
      'registry-call-pass': pass,
      'registry-call-id': callId,
      'registry-call-timeout': '9000',
      'registry-call-caller': applicantPersonCaller,
      traceparent: '00-' + callId + '-' + '4'.repeat(16) + '-01',
      'x-envoy-auth-headers-to-remove': 'cookie,authorization,registry-acting-for,registry-acting-for-actor,txn-token',
    }).end()
  })
  const host = await listen(t, (_request, response) => response.writeHead(204).end())
  const root = await tempPageDirectory(t, 'registry-session-page-refusal-')
  const actorProfiles = { applicant: 'permit-applicant' }
  const session = createSessionGateway({
    publicOrigin: sessionPeer.origin,
    checkOrigin: sessionPeer.origin,
    passCheckOrigin: sessionPeer.origin,
    actorProfiles,
    products: { permits: { origin: host.origin, actorProfiles } },
    callerActors: [['preview', 'http://issuer.example', 'applicant-subject', 'applicant']],
  })
  const baseOptions = {
    origin: null, port: 0, productId: 'permits', breg: host.origin,
    application: host.origin, session, publicDirectory: root,
    sessionProducts: { permits: { origin: host.origin, kind: 'breg' } },
    preview: {
      page: '/', functions: ['who'],
      actors: { applicant: { breg: {} } }, functionActors: { who: ['applicant'] },
    },
    functionProducts: { who: ['permits'] }, declarationDigest: 'd'.repeat(64),
  }
  const gateway = await startPreviewGateway(baseOptions)
  t.after(() => gateway.close())
  const authoredGateway = await startPreviewGateway({
    ...baseOptions,
    sessionRoutes: [{ product: 'permits', prefix: '/service/records/', rewrite: '/v1/records/', signIns: ['preview'] }],
    sessionPages: ['/'],
  })
  t.after(() => authoredGateway.close())

  const pageRefusal = { status: 403, callId: true }
  const pageHeaders = { cookie: sessionCookie, origin: gateway.origin, 'registry-client': 'page' }
  for (const [name, marker] of Object.entries(callerContextMarkers)) {
    for (const value of [marker, '']) {
      for (const method of ['GET', 'POST']) {
        await assertContextRefusal(await fetch(gateway.origin + '/api/functions/who', {
          method, headers: { ...pageHeaders, [name]: value },
        }), pageRefusal)
      }
    }
  }
  await assertContextRefusal(await fetch(gateway.origin + '/api/functions/who', {
    method: 'HEAD', headers: { ...pageHeaders, 'txn-token': '' },
  }), { ...pageRefusal, head: true })
  // Refusal still happens before actor lookup even when signed out (would otherwise 401 on /session/me).
  await assertContextRefusal(await fetch(gateway.origin + '/api/functions/who', {
    headers: { 'registry-client': 'page', 'registry-acting-for': '' },
  }), pageRefusal)
  // Authored sign-in routes also refuse before session.actor probes /session/me or module checks.
  await assertContextRefusal(await fetch(authoredGateway.origin + '/api/functions/who', {
    headers: { cookie: sessionCookie, 'registry-client': 'page', 'registry-acting-for-actor': '' },
  }), pageRefusal)
  assert.equal(sessionPeer.calls.length, 0, 'Caller context headers must refuse before session.actor or session.check.')
  assert.equal(host.calls.length, 0)

  // Unknown private function preserves ordinary 404 without asking Session.
  const missing = await fetch(gateway.origin + '/api/functions/missing', {
    headers: { ...pageHeaders, 'txn-token': callerContextMarkers['txn-token'] },
  })
  assert.equal(missing.status, 404)
  assert.equal((await missing.json()).code, 'session.not-found')
  assert.equal(sessionPeer.calls.length, 0)

  // Control cases: clean private page function calls succeed on both standard and authored gateways.
  assert.equal((await fetch(gateway.origin + '/api/functions/who', { method: 'POST', headers: pageHeaders })).status, 204)
  assert.equal((await fetch(authoredGateway.origin + '/api/functions/who', {
    headers: { cookie: sessionCookie, 'registry-client': 'page' },
  })).status, 204)
  assert.equal(host.calls.length, 2)
  assert.deepEqual(sessionPeer.calls.map(call => call.url), [
    '/session/me', '/check/api/functions/who',
    '/session/me', '/check/service/records/', '/check/api/functions/who',
  ])
})

test('machine functions refuse caller context headers with 401 Bearer before token verification', async t => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const issuer = 'https://issuer.example'
  const audience = 'urn:preview:functions'
  const now = Math.floor(Date.now() / 1000)
  const jwt = (claims = {}) => {
    const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
    const signed = encode({ alg: 'ES256', typ: 'at+jwt' }) + '.' + encode({
      iss: issuer, aud: audience, sub: 'worker-client', client_id: 'worker-client',
      scope: 'function:draft', iat: now, exp: now + 300, registry_actor_kind: 'service', ...claims,
    })
    return signed + '.' + sign('sha256', Buffer.from(signed), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')
  }
  const machineToken = jwt()
  const publishToken = jwt({ sub: 'publisher', client_id: 'publisher', scope: 'function:publish' })

  const host = await listen(t, (_request, response) => response.writeHead(204).end())
  const root = await tempPageDirectory(t, 'registry-session-machine-refusal-')
  const basePasses = createCallPasses()
  let mints = 0
  const passes = {
    mint(entry) { mints++; return basePasses.mint(entry) },
    end(pass) { return basePasses.end(pass) },
  }
  const logs = []
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: host.origin,
    application: host.origin, publicDirectory: root,
    passes,
    log: line => logs.push(line),
    // Machine calls never ask Session.
    session: { check: () => assert.fail('A machine call must not reach Session.') },
    preview: { page: '/', functions: ['draft'], machineOnlyFunctions: ['publish'], actor: 'applicant', breg: {} },
    machine: {
      issuer, audience, jwk: publicKey.export({ format: 'jwk' }),
      functions: {
        draft: { 'worker-client': { kind: 'machine', role: 'writer' } },
        publish: {
          publisher: { kind: 'machine', role: 'publisher' },
          stale: { kind: 'coordinator', role: 'publisher' },
        },
      },
    },
  })
  t.after(() => gateway.close())

  const call = (name, token, headers = {}, { method = 'POST', keyed = true } = {}) => fetch(
    gateway.origin + '/api/machine/functions/' + name,
    {
      method,
      headers: {
        ...(keyed && { 'idempotency-key': 'call-key-1' }),
        ...(token && { authorization: 'Bearer ' + token }),
        ...headers,
      },
    },
  )

  // Control cases prove token verification, route disclosure, and dispatch work normally.
  assert.equal((await call('draft', machineToken)).status, 204)
  assert.equal((await call('publish', publishToken)).status, 204)
  const staleToken = jwt({ sub: 'stale', client_id: 'stale', scope: 'function:publish' })
  for (const name of ['publish', 'missing']) assert.equal((await call(name, staleToken)).status, 401)
  assert.equal((await call('missing', machineToken)).status, 404)
  assert.equal(host.calls.length, 2)
  assert.deepEqual(contextHeadersOf(host.calls[0].headers), [null, null, null])
  assert.deepEqual(contextHeadersOf(host.calls[1].headers), [null, null, null])

  const hostBefore = host.calls.length
  const mintsBefore = mints
  const logsBefore = logs.length
  const machineRefusal = { status: 401, callId: false, wwwAuthenticate: 'Bearer' }

  for (const [name, marker] of Object.entries(callerContextMarkers)) {
    for (const value of [marker, '']) {
      await assertContextRefusal(await call('draft', machineToken, { [name]: value }), machineRefusal)
      await assertContextRefusal(await call('publish', publishToken, { [name]: value }), machineRefusal)
    }
  }
  // Refusal precedes token verification, 404 route lookup and the idempotency-key check.
  await assertContextRefusal(await call('missing', machineToken, { 'txn-token': '' }), machineRefusal)
  await assertContextRefusal(await call('draft', machineToken, { 'registry-acting-for': '' }, { keyed: false }), machineRefusal)
  await assertContextRefusal(await call('publish', publishToken, { 'registry-acting-for-actor': '' }), machineRefusal)
  await assertContextRefusal(await call('draft', machineToken, { 'txn-token': '' }, { method: 'HEAD', keyed: false }), { ...machineRefusal, head: true })

  assert.equal(host.calls.length, hostBefore)
  assert.equal(mints, mintsBefore)
  assert.equal(logs.length, logsBefore)
})

test('the webhook check sends the exact provider bytes and signature headers only to its own Session listener', async t => {
  const pass = 'rsp1_webhook2_' + 'W'.repeat(43)
  const callId = '3'.repeat(32)
  const traceparent = '00-' + '3'.repeat(32) + '-' + '4'.repeat(16) + '-01'
  const received = []
  const server = createServer(async (request, response) => {
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    received.push({ method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks) })
    if (request.url.startsWith('/pass/')) {
      response.writeHead(200, { traceparent, 'x-envoy-auth-headers-to-remove': 'cookie' }).end()
      return
    }
    if (request.headers['webhook-signature'] === 'v1,refused') {
      response.writeHead(401, { 'content-type': 'application/problem+json' })
        .end(JSON.stringify({ code: 'session.refused', status: 401 }))
      return
    }
    // The ordinary check answers webhook context too, which the gateway must not forward from it.
    response.writeHead(200, {
      'registry-call-pass': pass,
      'registry-call-id': callId,
      'registry-call-timeout': '30000',
      traceparent,
      'registry-call-key': 'webhook:' + callId,
      'registry-call-webhook-event': callId,
      'registry-call-webhook-received-at': '2026-12-16T10:00:00.000Z',
      'x-envoy-auth-headers-to-remove': 'webhook-signature',
    }).end()
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  const peer = 'http://127.0.0.1:' + server.address().port
  const closedOrigin = 'http://127.0.0.1:' + await unusedLoopbackPort()
  const session = createSessionGateway({
    publicOrigin: peer, checkOrigin: peer, passCheckOrigin: peer, webhookCheckOrigin: peer,
  })
  const token = randomBytes(32).toString('base64url')
  const target = '/api/webhooks/functions/receive/' + token
  // Synthetic signature values: no real secret signs them.
  const provider = {
    'webhook-id': 'msg_synthetic',
    'webhook-timestamp': '1765879200',
    'webhook-signature': 'v1,c3ludGhldGlj',
  }
  const forged = {
    'content-type': 'application/octet-stream',
    cookie: 'registry-session-' + runId + '=opaque',
    authorization: 'Bearer caller',
    'registry-call-key': 'webhook:forged',
    'registry-call-webhook-event': 'forged',
    'registry-call-webhook-received-at': '2000-01-01T00:00:00.000Z',
    'x-provider-extra': 'kept',
  }
  const body = Buffer.from([0xff, 0xfe, 0x00, 0x80, 0x7b, 0x0d, 0x0a, 0xc3])
  const request = (headers, bytes = body, path = target) => ({
    method: 'POST', target: path, headers: new Headers({ ...provider, ...forged, ...headers }), body: bytes,
  })

  const allowed = await session.webhookCheck(request({}))
  assert.equal(allowed.kind, 'allow')
  const sent = received.at(-1)
  assert.equal(sent.method, 'POST')
  assert.equal(sent.url, '/webhook' + target)
  assert.equal(Buffer.compare(sent.body, body), 0, 'The webhook check changed the provider bytes.')
  assert.equal(sent.headers['content-length'], String(body.length))
  assert.deepEqual(Object.keys(sent.headers).filter(name => !['host', 'connection', 'content-length'].includes(name)).sort(),
    ['webhook-id', 'webhook-signature', 'webhook-timestamp'])
  assert.deepEqual(Object.fromEntries(Object.keys(provider).map(name => [name, sent.headers[name]])), provider)
  assert.equal(allowed.headers.get('registry-call-key'), 'webhook:' + callId)
  assert.equal(allowed.headers.get('registry-call-webhook-event'), callId)
  assert.equal(allowed.headers.get('registry-call-webhook-received-at'), '2026-12-16T10:00:00.000Z')
  assert.equal(allowed.headers.get('registry-call-pass'), pass)
  assert.equal(allowed.headers.get('authorization'), null)
  assert.equal(allowed.headers.get('webhook-signature'), null)
  assert.equal(allowed.headers.get('x-provider-extra'), 'kept')

  // The webhook check remembers the admitted pass for the function's product calls.
  const passed = await session.passCheck({
    method: 'GET', target: '/registry/permits/v1/records', headers: new Headers({ authorization: 'Bearer ' + pass }),
  })
  assert.equal(passed.kind, 'allow')
  assert.equal(passed.headers.get('registry-call-id'), callId)
  assert.ok(Number(passed.headers.get('registry-call-timeout')) <= 30_000)

  const empty = await session.webhookCheck(request({}, Buffer.alloc(0)))
  assert.equal(empty.kind, 'allow')
  assert.equal(received.at(-1).body.length, 0)
  assert.equal(received.at(-1).headers['content-length'], '0')

  // The ordinary check stays bodyless and never forwards webhook context.
  const checked = await session.check(request({}))
  assert.equal(checked.kind, 'allow')
  assert.equal(received.at(-1).url, '/check' + target)
  assert.equal(received.at(-1).body.length, 0)
  for (const name of ['webhook-id', 'webhook-timestamp', 'webhook-signature']) assert.equal(received.at(-1).headers[name], undefined)
  for (const name of ['registry-call-key', 'registry-call-webhook-event', 'registry-call-webhook-received-at']) {
    assert.equal(checked.headers.get(name), null, name)
  }

  const refused = await session.webhookCheck(request({ 'webhook-signature': 'v1,refused' }))
  assert.equal(refused.kind, 'answer')
  assert.equal(refused.response.status, 401)
  assert.deepEqual(await refused.response.json(), { code: 'session.refused', status: 401 })

  const before = received.length
  const unavailable = async (gateway, input) => {
    const result = await gateway.webhookCheck(input)
    assert.equal(result.kind, 'answer')
    assert.equal(result.response.status, 503)
    const text = await result.response.text()
    assert.equal(JSON.parse(text).code, 'session.unavailable')
    assert.ok(!text.includes(token), 'A webhook diagnostic named the path token.')
  }
  await unavailable(createSessionGateway({ publicOrigin: peer, checkOrigin: peer, passCheckOrigin: peer }), request({}))
  await unavailable(createSessionGateway({ publicOrigin: peer, checkOrigin: peer, webhookCheckOrigin: closedOrigin }), request({}))
  await unavailable(session, request({}, body.toString('latin1')))
  await unavailable(session, request({}, null))
  await unavailable(session, request({}, body, target + '#fragment'))
  assert.equal(received.length, before, 'A refused webhook check reached Session.')
  assert.deepEqual(await session.webhookCheck(request({}), { deadline: performance.now() - 1 }), { kind: 'expired' })
  assert.equal(received.length, before)
  assert.throws(() => createSessionGateway({ publicOrigin: peer, checkOrigin: peer, webhookCheckOrigin: 'http://example.test:1' }),
    { message: 'webhookCheckOrigin must be an exact IPv4 loopback HTTP origin with an explicit port.' })
})

test('a webhook delivery reaches its function only through the Session webhook check and its pass', { timeout: 20000 }, async t => {
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const webhookCaller = encode({ kind: 'service', via: 'webhook', role: null, clientId: 'webhook' })
  const personCaller = encode({
    kind: 'person', via: 'page', person: { subject: 'subject', issuer: 'http://issuer.example', signInKind: 'preview', claims: {} },
  })
  const receivedAt = '2026-12-16T10:00:00.000Z'
  const sessionCalls = []
  const releases = []
  const admitted = []
  let switchGeneration
  // A loopback Session: the webhook check decides from the synthetic
  // signature value. No secret signs anything here.
  const sessionServer = createServer(async (request, response) => {
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    sessionCalls.push({ method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks) })
    if (request.url === '/pass/registry-call-pass') {
      releases.push([request.headers.authorization, request.headers['registry-function-status']])
      response.writeHead(204).end()
      return
    }
    if (request.url.startsWith('/pass/')) {
      // The swap of an inline webhook's pass is where Session signs its context.
      response.writeHead(200, {
        authorization: 'Bearer synthetic-product-token', 'txn-token': 'synthetic.swap.context',
        'x-envoy-auth-headers-to-remove': 'authorization',
      }).end()
      return
    }
    const signature = request.headers['webhook-signature']
    if (signature === 'v1,refused') {
      response.writeHead(401, { 'content-type': 'application/problem+json', 'registry-session-answer': '1' })
        .end(JSON.stringify({ type: sessionProblemType + 'refused', title: 'Unauthorized', status: 401, code: 'session.refused' }))
      return
    }
    if (signature === 'v1,unavailable') {
      response.writeHead(503, { 'content-type': 'application/problem+json', 'registry-session-answer': '1', 'retry-after': '5' })
        .end(JSON.stringify({ type: sessionProblemType + 'unavailable', title: 'Unavailable', status: 503, code: 'session.unavailable' }))
      return
    }
    if (signature === 'v1,reload') switchGeneration()
    const callId = (admitted.length + 1).toString(16).padStart(32, 'a')
    const pass = 'rsp1_webhook2_' + callId.slice(-11).repeat(4).slice(0, 43)
    admitted.push({ callId, pass })
    response.writeHead(200, {
      'registry-call-pass': pass,
      'registry-call-id': callId,
      'registry-call-timeout': signature === 'v1,slow' ? '200' : '90000',
      'registry-call-caller': signature === 'v1,person' ? personCaller : webhookCaller,
      traceparent: '00-' + callId + '-' + '4'.repeat(16) + '-01',
      'registry-call-key': 'webhook:' + callId,
      'registry-call-webhook-event': callId,
      'registry-call-webhook-received-at': receivedAt,
      // An admission never hands the function a context, even one Session sent.
      'txn-token': 'synthetic.admission.context',
      'registry-acting-for': '00000000-0000-4000-8000-0000000000aa',
      'x-envoy-auth-headers-to-remove': 'authorization',
    }).end()
  })
  await new Promise(resolve => sessionServer.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => sessionServer.close(resolve)))
  const sessionOrigin = 'http://127.0.0.1:' + sessionServer.address().port

  const handled = []
  const module = {
    async handle(request, deadline, bodyBytes) {
      const body = Buffer.from(await request.arrayBuffer())
      handled.push({ url: request.url, headers: Object.fromEntries(request.headers), body, deadline, bodyBytes })
      if (request.headers.get('webhook-signature') === 'v1,slow') {
        await new Promise(resolve => {
          const timer = setTimeout(resolve, 5000)
          request.signal.addEventListener('abort', () => { clearTimeout(timer); resolve() }, { once: true })
        })
      }
      return new Response('handled', { status: 202, headers: { 'x-handler': 'yes' } })
    },
    notStarted: () => Response.json({ code: 'function.not-started' }, { status: 503, headers: { 'retry-after': '1' } }),
  }
  const preview = {
    page: '/', functions: ['draft'], machineOnlyFunctions: ['publish'], webhookFunctions: ['receive', 'publish'],
    actors: { applicant: { breg: {} } },
  }
  const limits = bodyBytes => ({ timeoutSeconds: 120, bodyBytes, concurrency: { perCaller: 4, total: 8 } })
  const generation = id => ({
    id, handlers: new Map([['receive', module], ['publish', module], ['draft', module]]),
    policy: previewPolicy(preview), declarationDigest: 'd'.repeat(64),
    functionLimits: { receive: limits(16 * 1024), publish: limits(8 * 1024 * 1024), draft: limits(1024) },
    functionTimeouts: { receive: 120_000, publish: 120_000, draft: 10_000 },
    functionProducts: { receive: [], publish: [], draft: ['permits'] }, functionServiceProducts: {},
    machineFunctions: new Set(['publish']),
  })
  const live = [generation(1), generation(2)]
  let active = live[0]
  switchGeneration = () => { active = live[1] }
  const held = []
  const generations = {
    current: () => active,
    get: id => live.find(candidate => candidate.id === id),
    hold(candidate) {
      held.push(candidate.id)
      return () => {}
    },
    warn() {},
  }
  const key = 'synthetic-function-host-key-0123456789abcdefghij'
  const host = await startFunctionHost(undefined, {
    authorize: functionHostAuthorizer(key), machineOnly: new Set(['publish']), machineFunctions: new Set(['publish']),
    generations,
  })
  t.after(() => host.close())
  const root = await mkdtemp(join(tmpdir(), 'registry-session-webhook-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const session = createSessionGateway({
    publicOrigin: sessionOrigin, checkOrigin: sessionOrigin, passCheckOrigin: sessionOrigin, webhookCheckOrigin: sessionOrigin,
    timeoutMilliseconds: 2000,
  })
  const logs = []
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', publicDirectory: root,
    application: host.origin, functionKey: key, session, generations, preview,
    passes: { mint: () => assert.fail('A webhook call must not mint a local pass'), end: () => {} },
    functionProducts: { receive: [], publish: [], draft: ['permits'] }, declarationDigest: 'd'.repeat(64),
    log: line => logs.push(line),
  })
  t.after(() => gateway.close())

  const provider = { 'webhook-id': 'msg_synthetic', 'webhook-timestamp': '1765879200', 'webhook-signature': 'v1,c3ludGhldGlj' }
  const forged = {
    'content-type': 'application/octet-stream',
    cookie: sessionCookie,
    authorization: 'Bearer forged',
    'registry-call-pass': 'forged',
    'registry-call-key': 'webhook:forged',
    'registry-call-webhook-event': 'forged',
    'registry-call-webhook-received-at': '2000-01-01T00:00:00.000Z',
    'x-registry-preview-function': 'forged',
    'txn-token': 'synthetic.provider.context',
    'registry-acting-for': '00000000-0000-4000-8000-0000000000bb',
    'registry-acting-for-actor': '00000000-0000-4000-8000-0000000000cc',
    'x-provider-extra': 'kept',
  }
  const bytes = Buffer.from([0xff, 0xfe, 0x00, 0x80, 0x7b, 0x0d, 0x0a, 0xc3])
  const deliver = (path, { method = 'POST', headers = {}, body = bytes } = {}) => new Promise((resolve, reject) => {
    const outgoing = httpRequest(gateway.origin + path, {
      method, headers: { ...provider, ...forged, ...headers, ...(body !== undefined && { 'content-length': String(body.length) }) },
    }, incoming => {
      const chunks = []
      incoming.on('data', chunk => chunks.push(chunk))
      incoming.once('error', reject)
      incoming.once('end', () => resolve({ status: incoming.statusCode, headers: incoming.headers, body: Buffer.concat(chunks) }))
    })
    outgoing.once('error', reject)
    outgoing.end(body)
  })
  const webhookChecks = () => sessionCalls.filter(call => !call.url.startsWith('/pass/'))

  // A signed delivery reaches the handler with the provider's exact bytes and
  // the call Session admitted. Session sees the bytes and the signature
  // headers only, on its webhook listener.
  const accepted = await deliver('/api/webhooks/functions/receive')
  assert.equal(accepted.status, 202, accepted.body.toString())
  assert.equal(accepted.body.toString(), 'handled')
  assert.equal(accepted.headers['x-handler'], 'yes')
  assert.equal(accepted.headers['registry-call-id'], admitted[0].callId)
  assert.equal(webhookChecks().length, 1)
  const checked = webhookChecks()[0]
  assert.equal(checked.method, 'POST')
  assert.equal(checked.url, '/webhook/api/webhooks/functions/receive')
  assert.equal(Buffer.compare(checked.body, bytes), 0)
  assert.deepEqual(Object.keys(checked.headers).filter(name => !['host', 'connection', 'content-length'].includes(name)).sort(),
    ['webhook-id', 'webhook-signature', 'webhook-timestamp'])
  assert.equal(handled.length, 1)
  const call = handled[0]
  assert.equal(call.url, gateway.origin + '/api/webhooks/functions/receive')
  assert.equal(Buffer.compare(call.body, bytes), 0, 'The handler did not receive the provider bytes.')
  assert.deepEqual(Object.fromEntries(['registry-call-pass', 'registry-call-id', 'registry-call-caller', 'registry-call-key',
    'registry-call-webhook-event', 'registry-call-webhook-received-at', 'traceparent'].map(name => [name, call.headers[name]])), {
    'registry-call-pass': admitted[0].pass,
    'registry-call-id': admitted[0].callId,
    'registry-call-caller': webhookCaller,
    'registry-call-key': 'webhook:' + admitted[0].callId,
    'registry-call-webhook-event': admitted[0].callId,
    'registry-call-webhook-received-at': receivedAt,
    traceparent: '00-' + admitted[0].callId + '-' + '4'.repeat(16) + '-01',
  })
  // A webhook-only function keeps its own timeout above the page cap.
  const forwardedTimeout = Number(call.headers['registry-call-timeout'])
  assert.ok(forwardedTimeout > 60_000 && forwardedTimeout <= 90_000, String(forwardedTimeout))
  for (const name of ['authorization', 'cookie', 'x-registry-preview-function', 'x-registry-preview-origin',
    'x-registry-preview-caller', 'x-registry-preview-machine', 'x-registry-preview-generation',
    'txn-token', 'registry-acting-for', 'registry-acting-for-actor']) {
    assert.equal(call.headers[name], undefined, name)
  }
  assert.deepEqual(Object.fromEntries(Object.keys(provider).map(name => [name, call.headers[name]])), provider)
  assert.equal(call.headers['x-provider-extra'], 'kept')
  assert.equal(call.headers['content-type'], 'application/octet-stream')
  // The gateway and the host each hold the generation that serves the call.
  assert.deepEqual(held, [1, 1])
  // Session holds the function's product authority: its pass stays good past the page cap.
  const passed = await session.passCheck({
    method: 'GET', target: '/products/permits/v1/records', headers: new Headers({ authorization: 'Bearer ' + admitted[0].pass }),
  })
  assert.equal(passed.kind, 'allow')
  assert.ok(Number(passed.headers.get('registry-call-timeout')) > 60_000)
  // The product gets Session's context from the swap, beside the bearer it signs for.
  assert.equal(passed.headers.get('authorization'), 'Bearer synthetic-product-token')
  assert.equal(passed.headers.get('txn-token'), 'synthetic.swap.context')

  // A path token reaches Session only. Neither the handler nor a log sees it.
  const token = randomBytes(32).toString('base64url')
  const tokened = await deliver('/api/webhooks/functions/receive/' + token)
  assert.equal(tokened.status, 202)
  assert.equal(webhookChecks().at(-1).url, '/webhook/api/webhooks/functions/receive/' + token)
  assert.equal(handled.at(-1).url, gateway.origin + '/api/webhooks/functions/receive')
  assert.ok(!JSON.stringify(handled.at(-1).headers).includes(token), 'The handler received the path token.')

  // A function whose other caller is a machine still takes its webhook.
  const mixed = await deliver('/api/webhooks/functions/publish')
  assert.equal(mixed.status, 202)
  assert.equal(webhookChecks().at(-1).url, '/webhook/api/webhooks/functions/publish')
  assert.equal(handled.at(-1).url, gateway.origin + '/api/webhooks/functions/publish')

  // Refused before Session: no check, no dispatch.
  const checksBefore = webhookChecks().length
  const handledBefore = handled.length
  const notFound = async path => {
    const answer = await deliver(path)
    assert.equal(answer.status, 404, path)
    assert.equal(JSON.parse(answer.body).code, 'session.not-found', path)
  }
  for (const path of ['/api/webhooks/functions/draft', '/api/webhooks/functions/missing', '/api/webhooks/functions',
    '/api/webhooks/functions/receive/', '/api/webhooks/functions/receive/' + token + '/extra']) {
    await notFound(path)
  }
  const get = await deliver('/api/webhooks/functions/receive', { method: 'GET', body: undefined })
  assert.equal(get.status, 405)
  assert.equal(get.headers.allow, 'POST')
  const repeated = await deliver('/api/webhooks/functions/receive', { headers: { 'webhook-id': ['msg_one', 'msg_two'] } })
  assert.equal(repeated.status, 401)
  assert.equal(JSON.parse(repeated.body).code, 'session.refused')
  const tooLarge = await deliver('/api/webhooks/functions/receive', { body: Buffer.alloc(16 * 1024 + 1) })
  assert.equal(tooLarge.status, 413)
  assert.equal(JSON.parse(tooLarge.body).code, 'function.body-too-large')
  // A declared limit above 1 MiB is still bounded by the buffered check.
  const aboveCheck = await deliver('/api/webhooks/functions/publish', { body: Buffer.alloc(1024 * 1024 + 1) })
  assert.equal(aboveCheck.status, 413)
  assert.equal(webhookChecks().length, checksBefore)
  assert.equal(handled.length, handledBefore)

  // Session's refusal stops dispatch, and its unavailable answer keeps its retry-after.
  const refused = await deliver('/api/webhooks/functions/receive', { headers: { 'webhook-signature': 'v1,refused' } })
  assert.equal(refused.status, 401)
  assert.equal(JSON.parse(refused.body).code, 'session.refused')
  const unavailable = await deliver('/api/webhooks/functions/receive', { headers: { 'webhook-signature': 'v1,unavailable' } })
  assert.equal(unavailable.status, 503)
  assert.equal(unavailable.headers['retry-after'], '5')
  assert.equal(handled.length, handledBefore)

  // An admitted call that is not a webhook caller is released and answered as unavailable.
  const person = await deliver('/api/webhooks/functions/receive', { headers: { 'webhook-signature': 'v1,person' } })
  assert.equal(person.status, 503)
  assert.equal(person.headers['retry-after'], '1')
  assert.equal(JSON.parse(person.body).code, 'session.unavailable')
  assert.deepEqual(releases, [['Bearer ' + admitted.at(-1).pass, '503']])
  assert.equal(handled.length, handledBefore)

  // A late function answers the provider as a service caller: 503 with retry-after.
  const slow = await deliver('/api/webhooks/functions/receive', { headers: { 'webhook-signature': 'v1,slow' } })
  assert.equal(slow.status, 503)
  assert.equal(slow.headers['retry-after'], '1')
  assert.equal(JSON.parse(slow.body).code, 'function.timeout')
  assert.equal(handled.length, handledBefore + 1)

  // An admission that spans a reload dispatches on the live generation.
  const reloaded = await deliver('/api/webhooks/functions/receive', { headers: { 'webhook-signature': 'v1,reload' } })
  assert.equal(reloaded.status, 202)
  assert.deepEqual(held.slice(-2), [2, 2])

  // The ordinary check never carried a webhook delivery.
  assert.ok(sessionCalls.every(entry => entry.url.startsWith('/webhook/') || entry.url.startsWith('/pass/')))
  assert.ok(!logs.some(line => line.includes(token)), 'A log line named the path token.')
})

test('a webhook delivery Session cannot admit or that runs out of time before dispatch gets 503 with retry-after', async t => {
  const caller = Buffer.from(JSON.stringify({ kind: 'service', via: 'webhook', role: null, clientId: 'webhook' })).toString('base64url')
  const pass = 'rsp1_webhook2_' + 'L'.repeat(43)
  const callId = 'c'.repeat(32)
  // A loopback Session that refuses, answers its own retry-after, or admits
  // without the header list the gateway needs.
  const sessionPeer = await listen(t, (request, response) => {
    const signature = request.headers['webhook-signature']
    if (signature === 'v1,refused') {
      response.writeHead(401, { 'content-type': 'application/problem+json', 'registry-session-answer': '1' })
        .end(JSON.stringify({ type: sessionProblemType + 'refused', title: 'Unauthorized', status: 401, code: 'session.refused' }))
      return
    }
    if (signature === 'v1,limited') {
      response.writeHead(503, { 'content-type': 'application/problem+json', 'registry-session-answer': '1', 'retry-after': '7' })
        .end(JSON.stringify({ type: sessionProblemType + 'unavailable', title: 'Unavailable', status: 503, code: 'session.unavailable' }))
      return
    }
    response.writeHead(200, { 'registry-call-pass': pass, 'registry-call-id': callId }).end()
  })
  const closedOrigin = 'http://127.0.0.1:' + await unusedLoopbackPort()
  const closedSession = createSessionGateway({ publicOrigin: closedOrigin, checkOrigin: closedOrigin, webhookCheckOrigin: closedOrigin })
  const peerSession = createSessionGateway({
    publicOrigin: sessionPeer.origin, checkOrigin: sessionPeer.origin, webhookCheckOrigin: sessionPeer.origin,
  })
  const releases = []
  const session = {
    async webhookCheck(input, options) {
      const signature = input.headers.get('webhook-signature')
      if (signature === 'v1,closed') return closedSession.webhookCheck(input, options)
      if (signature !== 'v1,late') return peerSession.webhookCheck(input, options)
      // Session admits the call only once the delivery's own time has run out.
      while (performance.now() < options.deadline) {
        await new Promise(resolve => setTimeout(resolve, Math.ceil(options.deadline - performance.now())))
      }
      return {
        kind: 'allow',
        headers: new Headers({
          'registry-call-pass': pass, 'registry-call-id': callId, 'registry-call-timeout': '90000',
          'registry-call-caller': caller, traceparent: '00-' + callId + '-' + '4'.repeat(16) + '-01',
        }),
      }
    },
    async release(released, status) {
      releases.push([released, status])
      return true
    },
  }
  const application = await listen(t, (request, response) => response.writeHead(500).end())
  const root = await mkdtemp(join(tmpdir(), 'registry-session-webhook-failure-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', breg: 'http://127.0.0.1:9', publicDirectory: root,
    application: application.origin, functionKey: 'synthetic-function-host-key-0123456789abcdefghij', session,
    preview: { page: '/', functions: [], webhookFunctions: ['receive'], actors: { applicant: { breg: {} } } },
    passes: { mint: () => assert.fail('A webhook call must not mint a local pass'), end: () => {} },
    functionTimeouts: { receive: 1000 }, log: () => {},
  })
  t.after(() => gateway.close())
  const deliver = signature => new Promise((resolve, reject) => {
    const body = Buffer.from('{}')
    const outgoing = httpRequest(gateway.origin + '/api/webhooks/functions/receive', {
      method: 'POST',
      headers: {
        'webhook-id': 'msg_synthetic', 'webhook-timestamp': '1765879200', 'webhook-signature': signature,
        'content-length': String(body.length),
      },
    }, incoming => {
      const chunks = []
      incoming.on('data', chunk => chunks.push(chunk))
      incoming.once('error', reject)
      incoming.once('end', () => resolve({ status: incoming.statusCode, headers: incoming.headers, body: Buffer.concat(chunks) }))
    })
    outgoing.once('error', reject)
    outgoing.end(body)
  })
  const retryable = (answer, code) => {
    assert.equal(answer.status, 503, answer.body.toString())
    assert.equal(answer.headers['retry-after'], '1')
    assert.equal(JSON.parse(answer.body).code, code)
  }

  // Session out of reach answers the provider as a service caller.
  retryable(await deliver('v1,closed'), 'session.unavailable')
  assert.deepEqual(releases, [])
  // An admission the gateway cannot read releases its pass once.
  retryable(await deliver('v1,broken'), 'session.unavailable')
  assert.deepEqual(releases, [[pass, 503]])
  // Admitted after the delivery's time ran out: not dispatched, released once.
  retryable(await deliver('v1,late'), 'function.timeout')
  assert.deepEqual(releases, [[pass, 503], [pass, 504]])
  // Session's own retry-after and its refusal stay as Session sent them.
  const limited = await deliver('v1,limited')
  assert.equal(limited.status, 503)
  assert.equal(limited.headers['retry-after'], '7')
  const refused = await deliver('v1,refused')
  assert.equal(refused.status, 401)
  assert.equal(refused.headers['retry-after'], undefined)
  assert.equal(JSON.parse(refused.body).code, 'session.refused')
  assert.equal(releases.length, 2)
  assert.equal(application.calls.length, 0, 'A webhook handler started.')
})
