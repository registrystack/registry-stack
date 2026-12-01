import { strict as assert } from 'node:assert'
import { chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer, request } from 'node:http'
import { test } from 'node:test'
import { coordinatorBearer, functionHostAuthorizer, startFunctionHost } from '../host.mjs'
import { collectStaticFiles, compileRoutes, previewPolicy, startPreviewGateway } from '../gateway.mjs'
import { configure, prepareRuntimeConfig, readHostKey } from '../config.mjs'
import { buildPreview } from '../build.mjs'
import { createHash } from 'node:crypto'

test('preview policy matches both Record revision parameters without expanding methods or routes', () => {
  const recordId = '00000000-0000-0000-0000-000000000001'
  const root = '/v1/records/applications/'
  for (const id of ['{record_id}', '{recordId}']) {
    const policy = previewPolicy({ page: '/', functions: [], breg: { get: [root + id + '/revisions/{revision}'] } })
    assert.equal(policy.allowsBreg('GET', root + recordId + '/revisions/2'), true)
    assert.equal(policy.allowsBreg('GET', root + recordId + '/revisions/9223372036854775807'), true)
    assert.equal(policy.allowsBreg('POST', root + recordId + '/revisions/2'), false)
    for (const suffix of ['0', '-1', '2%2fother', '9223372036854775808', '2/another']) {
      assert.equal(policy.allowsBreg('GET', root + recordId + '/revisions/' + suffix), false)
    }
    assert.equal(policy.allowsBreg('GET', root + 'not-a-uuid/revisions/2'), false)
  }
  for (const path of [root + '{anything}', root + '{recordId}/{record_id}', root + '{recordId}/revisions/{revision}/{revision}']) {
    assert.throws(() => previewPolicy({ page: '/', functions: [], breg: { get: [path] } }), /preview route/u)
  }
})

test('preview build forwards the generator diagnostic', async (t) => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-preview-diagnostic-')))
  t.after(() => rm(root, { recursive: true }))
  const file = join(root, 'service.yaml')
  const ui = join(root, 'web')
  const entry = join(root, 'functions', 'renew', 'index.ts')
  const generator = join(root, 'generator')
  await mkdir(ui)
  await mkdir(join(root, 'functions', 'renew'), { recursive: true })
  await writeFile(file, 'fixture declaration')
  await writeFile(entry, 'export default () => {}')
  const diagnostic = '/paths/~1v1~1records~1fixture/get: unsupported fixture schema'
  await writeFile(generator, `#!/bin/sh\nprintf '%s\\n' '${diagnostic}' >&2\nexit 1\n`, { mode: 0o700 })
  const execPath = process.execPath
  process.execPath = generator
  try {
    await assert.rejects(buildPreview({
      file, workspaceRoot: root, declarationDigest: createHash('sha256').update('fixture declaration').digest('hex'),
      product: { id: 'licenses', member: 'licenses', project: root, profile: 'holder' },
      ui: { project: ui, output: join(ui, 'dist') },
      functions: { renew: entry },
      preview: { page: '/', breg: {}, functions: ['renew'] },
    }, join(root, 'artifact')), { message: diagnostic })
  } finally {
    process.execPath = execPath
  }
})

test('prepare binds the run to the declaration, product, audience and loopback address', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-test-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  const authorizationFile = join(root, 'authorization')
  await writeFile(deployment, 'service declaration')
  await writeFile(authorizationFile, 'Authorization: Bearer synthetic.actor.token\n', { mode: 0o600 })
  const keyFile = join(root, 'function-host-key')
  const declarationDigest = createHash('sha256').update('service declaration').digest('hex')
  const artifact = { declarationDigest, product: { id: 'licenses', member: 'licenses', audience: 'urn:preview', profile: 'holder' } }
  const run = {
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin: 'http://127.0.0.1:23456', port: 23456, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:preview' },
    preview: {
      productId: 'licenses', profile: 'holder', authorizationFile, declarationDigest,
      functionHost: { port: 45678, keyFile },
    },
  }
  const valid = await prepareRuntimeConfig({ artifact, deployment, run })
  assert.equal(valid.breg.baseUrl, run.breg.baseUrl)
  assert.deepEqual(valid.preview.functionHost, { port: 45678, keyFile })
  for (const invalid of [
    { ...run, breg: { ...run.breg, audience: 'urn:wrong' } },
    { ...run, breg: { ...run.breg, baseUrl: 'http://example.test:34567' } },
    { ...run, preview: { ...run.preview, productId: 'wrong' } },
    { ...run, preview: { ...run.preview, profile: 'wrong' } },
    { ...run, preview: { ...run.preview, declarationDigest: 'wrong' } },
    { ...run, port: 34567 },
    { ...run, preview: { ...run.preview, functionHost: undefined } },
    { ...run, preview: { ...run.preview, functionHost: { port: 23456, keyFile } } },
    { ...run, preview: { ...run.preview, functionHost: { port: 34567, keyFile } } },
    { ...run, preview: { ...run.preview, functionHost: { port: 0, keyFile } } },
    { ...run, preview: { ...run.preview, functionHost: { port: 45678, keyFile: 'relative-key' } } },
  ]) {
    await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run: invalid }))
  }
  await writeFile(deployment, 'changed declaration')
  await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run }), /declaration changed/i)
})

test('static output preserves its allowlist and aggregate byte limit', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-static-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), 'page')
  await writeFile(join(root, 'ignored.txt'), 'ignored')
  await symlink('index.html', join(root, 'linked.html'))
  assert.deepEqual([...await collectStaticFiles(root)].map(([path]) => path), ['/index.html'])

  const large = Buffer.alloc(17 * 1024 * 1024)
  await writeFile(join(root, 'a.js'), large)
  await writeFile(join(root, 'b.js'), large)
  await assert.rejects(collectStaticFiles(root), /exceeds 32 MiB/u)
})

test('gateway permits exact paths and forwards only the chosen principal', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-test-'))
  t.after(() => rm(root, { recursive: true }))
  const publicDirectory = join(root, 'public')
  await mkdir(publicDirectory)
  await writeFile(join(publicDirectory, 'page.html'), '<p>Real page</p>')
  let upstreamCount = 0
  let productCount = 0
  let token = 'Bearer synthetic.actor.token'
  const privateHost = await startFunctionHost(new Map([
    ['renew', async (request) => {
      upstreamCount++
      assert.equal(request.headers.get('authorization'), token)
      assert.equal(request.headers.get('cookie'), null)
      assert.equal(request.headers.get('x-registry-preview-function'), null)
      return new Response('renewed')
    }],
  ]), { authorize: request => request.headers.get('x-registry-preview-function') === 'test-only-function-key' })
  t.after(() => privateHost.close())
  const product = createServer((request, response) => {
    productCount++
    const headersValid = request.headers.authorization === token && request.headers.cookie === undefined
    const url = new URL(request.url, 'http://127.0.0.1')
    response.writeHead(headersValid ? 200 : 400).end(url.searchParams.get('accessProfile'))
  })
  await new Promise(resolve => product.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => product.close(resolve)))
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'licenses', profile: 'holder',
    breg: 'http://127.0.0.1:' + product.address().port, application: privateHost.origin,
    functionKey: 'test-only-function-key',
    authorization: () => token, publicDirectory,
    preview: { page: '/page.html', breg: { get: ['/v1/records/licenses/{recordId}'], post: [] }, functions: ['renew'] },
  })
  t.after(() => gateway.close())
  const headers = { origin: gateway.origin, 'registry-client': 'page', authorization: 'Bearer browser.value', cookie: 'browser=value' }
  const endpoint = gateway.origin + '/api/functions/renew'
  assert.equal((await fetch(gateway.origin + '/_rstack/ready')).status, 204)
  assert.equal(await (await fetch(gateway.origin)).text(), '<p>Real page</p>')
  assert.equal((await fetch(endpoint, { method: 'POST' })).status, 403)
  assert.equal((await fetch(endpoint, { method: 'POST', headers: { ...headers, origin: 'https://other.invalid' } })).status, 403)
  const wrongHost = await new Promise((resolve, reject) => {
    request(endpoint, { method: 'POST', headers: { ...headers, host: 'wrong.invalid' } }, response => {
      response.resume()
      resolve(response.statusCode)
    }).on('error', reject).end()
  })
  assert.equal(wrongHost, 403)
  assert.equal((await fetch(gateway.origin + '/api/functions/unknown', { method: 'POST', headers })).status, 404)
  assert.equal((await fetch(gateway.origin + '/registry/licenses/v1/records/licenses/extra/path', { headers })).status, 404)
  const record = gateway.origin + '/registry/licenses/v1/records/licenses/00000000-0000-0000-0000-000000000001'
  assert.equal((await fetch(record + '?accessProfile=other', { headers })).status, 403)
  assert.equal((await fetch(record + '?accessProfile=holder&accessProfile=other', { headers })).status, 403)
  const allowedRecord = await fetch(record, { headers })
  assert.equal(allowedRecord.status, 200)
  assert.equal(await allowedRecord.text(), 'holder')
  assert.equal(productCount, 1)
  assert.equal((await fetch(endpoint, { method: 'POST', headers, body: 'a'.repeat(32_769) })).status, 413)
  const privateRoute = privateHost.origin + '/functions/renew'
  assert.equal((await fetch(privateRoute, { method: 'POST' })).status, 401)
  assert.equal((await fetch(privateRoute, { method: 'POST', headers: { authorization: token } })).status, 401)
  assert.equal(await (await fetch(endpoint, { method: 'POST', headers })).text(), 'renewed')
  token = 'Bearer synthetic.rotated.token'
  assert.equal(await (await fetch(endpoint, { method: 'POST', headers })).text(), 'renewed')
  assert.equal(upstreamCount, 2)
})

test('build refuses a changed declaration or a linked function before staging', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-test-'))
  t.after(() => rm(root, { recursive: true }))
  const file = join(root, 'service.yaml')
  const project = join(root, 'native')
  const ui = join(root, 'web')
  const functionDirectory = join(root, 'functions', 'renew')
  const entry = join(functionDirectory, 'index.ts')
  await mkdir(project)
  await mkdir(ui)
  await mkdir(functionDirectory, { recursive: true })
  await writeFile(file, 'changed declaration')
  await writeFile(entry, 'export default () => {}')
  const plan = {
    file, workspaceRoot: root, declarationDigest: 'original',
    product: { id: 'licenses', project, profile: 'holder' },
    ui: { project: ui, output: join(ui, 'dist') },
    functions: { renew: entry },
    preview: { page: '/preview.html', breg: {}, functions: ['renew'] },
  }
  await assert.rejects(buildPreview(plan, join(root, 'artifact')), /declaration changed/i)
  const linked = join(root, 'functions', 'linked')
  await mkdir(linked)
  const external = join(root, 'other.ts')
  await writeFile(external, 'export default () => {}')
  await symlink(external, join(linked, 'index.ts'))
  await assert.rejects(buildPreview({
    ...plan, functions: { linked: join(linked, 'index.ts') },
    preview: { ...plan.preview, functions: ['linked'] },
  }, join(root, 'artifact')), /source resolves outside/i)
})

test('the function host binds its reserved port and admits only the run host key', async (t) => {
  const key = 'synthetic-function-host-key-0123456789abcdefghij'
  const authorize = functionHostAuthorizer(key)
  const call = headers => new Request('http://127.0.0.1/functions/renew', { method: 'POST', headers })
  // The gateway relays the page's principal with the host key header.
  assert.equal(authorize(call({ authorization: 'Bearer page.token', 'x-registry-preview-function': key })), 'gateway')
  // Coordinator presents the host key itself as its bearer credential.
  assert.equal(authorize(call({ authorization: 'Bearer ' + key })), 'coordinator')
  for (const headers of [
    { authorization: 'Bearer page.token' },
    { authorization: 'Bearer ' + key + 'x' },
    { authorization: 'Bearer page.token', 'x-registry-preview-function': 'wrong' },
    { authorization: 'Bearer ' + key, 'x-registry-preview-function': 'wrong' },
  ]) {
    assert.equal(authorize(call(headers)), false, JSON.stringify(headers))
  }
  assert.throws(() => functionHostAuthorizer('short'))

  const reservation = createServer()
  await new Promise(resolve => reservation.listen(0, '127.0.0.1', resolve))
  const { port } = reservation.address()
  await new Promise(resolve => reservation.close(resolve))
  let seen
  const host = await startFunctionHost(new Map([
    ['renew', async request => {
      seen = request.headers.get('authorization')
      return new Response('renewed')
    }],
  ]), { authorize, port })
  t.after(() => host.close())
  assert.equal(host.origin, 'http://127.0.0.1:' + port)
  const route = host.origin + '/functions/renew'
  assert.equal((await fetch(route, { method: 'POST', headers: { authorization: 'Bearer other.token' } })).status, 401)
  const answer = await fetch(route, { method: 'POST', headers: { authorization: 'Bearer ' + key } })
  assert.equal(await answer.text(), 'renewed')
  // The function receives a fixed placeholder, never the host key.
  assert.equal(seen, coordinatorBearer)
})

test('the run host key file must be owner-only, in the run directory, and well formed', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-key-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  await writeFile(deployment, 'service declaration')
  const declarationDigest = createHash('sha256').update('service declaration').digest('hex')
  const artifact = { declarationDigest, product: { id: 'licenses', member: 'licenses', audience: 'urn:preview', profile: 'holder' } }
  const authorizationFile = join(root, 'authorization')
  await writeFile(authorizationFile, 'Authorization: Bearer synthetic.actor.token\n', { mode: 0o600 })
  const keyFile = join(root, 'function-host-key')
  const key = 'synthetic-function-host-key-0123456789abcdefghij'
  const runFile = join(root, 'application-run.json')
  await writeFile(runFile, JSON.stringify({
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin: 'http://127.0.0.1:23456', port: 23456, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:preview' },
    preview: {
      productId: 'licenses', profile: 'holder', authorizationFile, declarationDigest,
      functionHost: { port: 45678, keyFile },
    },
  }))
  await writeFile(keyFile, key + '\n', { mode: 0o600 })
  await configure({ artifact, deployment, runFile })
  assert.equal(await readHostKey(keyFile), key)

  await chmod(keyFile, 0o640)
  await assert.rejects(configure({ artifact, deployment, runFile }), /owner-only/u)
  await chmod(keyFile, 0o600)
  await rm(keyFile)
  await writeFile(join(root, 'elsewhere'), key, { mode: 0o600 })
  await symlink(join(root, 'elsewhere'), keyFile)
  await assert.rejects(configure({ artifact, deployment, runFile }), /owner-only/u)
  await rm(keyFile)
  for (const malformed of ['short', key + ' extra', 'Bearer ' + key]) {
    await writeFile(keyFile, malformed, { mode: 0o600 })
    await assert.rejects(readHostKey(keyFile), /host key/u)
    await rm(keyFile)
  }
})

test('an actors policy compiles per-product routes and is exclusive with the single-actor form', () => {
  const actors = {
    applicant: { breg: { post: ['/v1/actions/submit-application'] }, coordinator: { get: ['/v1/runs/{runId}'], post: ['/v1/runs'] } },
    officer: { casework: { get: ['/v1/review-tasks'], post: ['/v1/review-tasks/{taskId}/decisions'] } },
  }
  const policy = previewPolicy({ page: '/', functions: ['assess-permit'], actors })
  assert.deepEqual([...policy.actors.keys()], ['applicant', 'officer'])
  const run = '00000000-0000-4000-8000-000000000001'
  assert.equal(policy.actors.get('applicant').coordinator('GET', '/v1/runs/' + run), true)
  assert.equal(policy.actors.get('applicant').coordinator('GET', '/v1/runs/not-a-uuid'), false)
  assert.equal(policy.actors.get('officer').casework('POST', '/v1/review-tasks/' + run + '/decisions'), true)
  assert.equal(policy.actors.get('officer').breg, undefined)
  assert.equal(policy.allowsBreg('GET', '/v1/records/licenses'), false)
  for (const invalid of [
    { page: '/', functions: [], actors, breg: {} },
    { page: '/', functions: [] },
    { page: '/', functions: [], actors: {} },
    { page: '/', functions: [], actors: { Applicant: {} } },
    { page: '/', functions: [], actors: { applicant: { messaging: {} } } },
    { page: '/', functions: [], actors: { applicant: { coordinator: { get: ['/v1/runs/{runId}/{taskId}'] } } } },
  ]) {
    assert.throws(() => previewPolicy(invalid), JSON.stringify(invalid))
  }
  assert.equal(compileRoutes({ get: ['/v1/review-tasks/{taskId}'] })('GET', '/v1/review-tasks/' + run), true)
})

test('a gateway relays each product with its own credential, profile and routes', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-products-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const seen = []
  const upstream = createServer((request, response) => {
    seen.push([request.headers.host.split(':')[1], request.url, request.headers.authorization])
    response.writeHead(200, { 'content-type': 'application/json' }).end('{}')
  })
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => upstream.close(resolve)))
  const other = createServer((request, response) => {
    seen.push(['other', request.url, request.headers.authorization])
    response.writeHead(403, { 'content-type': 'application/json' }).end('{"code":"profile.not-authorized"}')
  })
  await new Promise(resolve => other.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => other.close(resolve)))
  const origin = server => 'http://127.0.0.1:' + server.address().port
  const gateway = await startPreviewGateway({
    origin: null, port: 0, application: 'http://127.0.0.1:1', publicDirectory: root,
    preview: { page: '/', functions: ['assess-permit'], actors: { applicant: {} } },
    functionAuthorization: () => 'Bearer applicant.breg',
    products: {
      'permit-flow': { origin: origin(upstream), profile: null, authorization: () => 'Bearer applicant.coordinator',
        allows: compileRoutes({ post: ['/v1/runs'] }) },
      'permit-review': { origin: origin(other), profile: 'permit-requester', authorization: () => 'Bearer applicant.casework',
        allows: compileRoutes({ post: ['/v1/review-tasks/{taskId}/decisions'] }) },
    },
  })
  t.after(() => gateway.close())
  const headers = { origin: gateway.origin, 'registry-client': 'page', 'content-type': 'application/json' }
  const post = path => fetch(gateway.origin + path, { method: 'POST', headers, body: '{}' })
  assert.equal((await post('/registry/permit-flow/v1/runs')).status, 200)
  assert.equal((await post('/registry/permit-flow/v1/runs?accessProfile=x')).status, 404)
  assert.equal((await post('/registry/permit-flow/v1/other')).status, 404)
  const task = '00000000-0000-4000-8000-000000000002'
  const refused = await post('/registry/permit-review/v1/review-tasks/' + task + '/decisions')
  // The owning product's own refusal reaches the page unchanged.
  assert.equal(refused.status, 403)
  assert.equal((await refused.json()).code, 'profile.not-authorized')
  assert.equal((await post('/registry/permit-review/v1/review-tasks/' + task + '/decisions?accessProfile=permit-officer')).status, 403)
  assert.equal((await post('/registry/unknown/v1/runs')).status, 404)
  assert.deepEqual(seen.map(([, url, authorization]) => [url, authorization]), [
    ['/v1/runs', 'Bearer applicant.coordinator'],
    ['/v1/review-tasks/' + task + '/decisions?accessProfile=permit-requester', 'Bearer applicant.casework'],
  ])
})

test('prepare checks each actor origin, product, profile and credential against the plan', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-actors-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  await writeFile(deployment, 'service declaration')
  const declarationDigest = createHash('sha256').update('service declaration').digest('hex')
  const artifact = {
    declarationDigest,
    product: { id: 'permits', member: 'permits', audience: 'urn:permits', profile: 'permit-applicant' },
    routeProducts: [
      { id: 'casework', kind: 'casework', audience: 'urn:review' },
      { id: 'permit-flow', kind: 'coordinator', audience: 'urn:flow' },
    ],
    preview: { page: '/', functions: ['assess-permit'], actors: {
      applicant: { breg: { post: ['/v1/actions/submit-application'] }, coordinator: { post: ['/v1/runs'] } },
      officer: { casework: { get: ['/v1/review-tasks'] } },
    } },
  }
  const file = name => join(root, name)
  const run = {
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin: 'http://127.0.0.1:23456', port: 23456, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:permits' },
    preview: {
      productId: 'permits', profile: 'permit-applicant', declarationDigest,
      functionHost: { port: 45678, keyFile: file('key') },
      actors: [
        { name: 'applicant', origin: 'http://127.0.0.1:23456', port: 23456, products: {
          permits: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:permits', profile: 'permit-applicant', authorizationFile: file('a-breg') },
          'permit-flow': { baseUrl: 'http://127.0.0.1:34568', audience: 'urn:flow', profile: null, authorizationFile: file('a-flow') },
        } },
        { name: 'officer', origin: 'http://127.0.0.1:23457', port: 23457, products: {
          permits: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:permits', profile: 'permit-reader', authorizationFile: file('o-breg') },
          casework: { baseUrl: 'http://127.0.0.1:34569', audience: 'urn:review', profile: 'permit-officer', authorizationFile: file('o-casework') },
        } },
      ],
    },
  }
  const valid = await prepareRuntimeConfig({ artifact, deployment, run })
  assert.equal(valid.preview.actors.length, 2)
  const changed = change => {
    const copy = structuredClone(run)
    change(copy.preview.actors)
    return copy
  }
  for (const invalid of [
    changed(actors => actors.reverse()),
    changed(actors => { actors[1].port = 23456; actors[1].origin = 'http://127.0.0.1:23456' }),
    changed(actors => { actors[1].port = 45678; actors[1].origin = 'http://127.0.0.1:45678' }),
    changed(actors => { delete actors[1].products.casework }),
    changed(actors => { actors[0].products['permit-flow'].profile = 'permit-starter' }),
    changed(actors => { actors[1].products.casework.profile = null }),
    changed(actors => { actors[1].products.casework.audience = 'urn:other' }),
    changed(actors => { actors[1].products.casework.authorizationFile = 'relative' }),
    changed(actors => { actors[1].products.unknown = actors[1].products.casework }),
    { ...run, preview: { ...run.preview, authorizationFile: file('single') } },
  ]) {
    await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run: invalid }), JSON.stringify(invalid.preview.actors?.map(actor => actor.name)))
  }
})
