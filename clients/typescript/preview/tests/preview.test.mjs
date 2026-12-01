import { strict as assert } from 'node:assert'
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer, request } from 'node:http'
import { test } from 'node:test'
import { startFunctionHost } from '../host.mjs'
import { collectStaticFiles, startPreviewGateway } from '../gateway.mjs'
import { prepareRuntimeConfig } from '../config.mjs'
import { buildPreview } from '../build.mjs'
import { createHash } from 'node:crypto'

test('prepare binds the run to the declaration, product, audience and loopback address', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-test-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  const authorizationFile = join(root, 'authorization')
  await writeFile(deployment, 'service declaration')
  await writeFile(authorizationFile, 'Authorization: Bearer synthetic.actor.token\n', { mode: 0o600 })
  const declarationDigest = createHash('sha256').update('service declaration').digest('hex')
  const artifact = { declarationDigest, product: { id: 'licenses', member: 'licenses', audience: 'urn:preview', profile: 'holder' } }
  const run = {
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin: 'http://127.0.0.1:23456', port: 23456, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:preview' },
    preview: { productId: 'licenses', profile: 'holder', authorizationFile, declarationDigest },
  }
  const valid = await prepareRuntimeConfig({ artifact, deployment, run })
  assert.equal(valid.breg.baseUrl, run.breg.baseUrl)
  for (const invalid of [
    { ...run, breg: { ...run.breg, audience: 'urn:wrong' } },
    { ...run, breg: { ...run.breg, baseUrl: 'http://example.test:34567' } },
    { ...run, preview: { ...run.preview, productId: 'wrong' } },
    { ...run, preview: { ...run.preview, profile: 'wrong' } },
    { ...run, preview: { ...run.preview, declarationDigest: 'wrong' } },
    { ...run, port: 34567 },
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
