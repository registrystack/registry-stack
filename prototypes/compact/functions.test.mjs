// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { startHost } from '../../deploy/examples/business-registration/host.mjs'
import { buildBundle, coordinatorAuthorizer, startPreview } from './functions.mjs'

const application = { applicationId: 'permit', revisionId: '1', activity: 'Repair', site: 'Dock' }
const digest =
  'sha256:' +
  createHash('sha256')
    .update(JSON.stringify(Object.values(application)))
    .digest('hex')
const name = 'digest-application'

test('the test key names the calling workflow project', () => {
  const key = randomBytes(32).toString('base64url')
  const authorize = coordinatorAuthorizer(key)
  const headers = new Headers({ authorization: `Bearer ${key}` })
  assert.equal(authorize({ headers }), 'coordinator:digest-application')
})
const permit = fileURLToPath(
  new URL(
    '../../products/platform/examples/service-previews/permit-review/service.yaml',
    import.meta.url,
  ),
)

async function digestService(root) {
  const project = join(root, 'project')
  const source = join('functions', name)
  await mkdir(join(project, source), { recursive: true })
  for (const file of ['index.ts', 'digest.ts']) {
    await copyFile(join(dirname(permit), source, file), join(project, source, file))
  }
  const service = join(project, 'service.yaml')
  await writeFile(
    service,
    JSON.stringify({
      service: { publicService: 'review-a-permit' },
      functions: { [name]: { callers: { coordinator: {} } } },
    }),
  )
  return service
}

test('a review can be reproduced from a different private build directory', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'fn-'))
  t.after(() => rm(root, { recursive: true }))
  const service = await digestService(root)
  const first = await buildBundle(join(root, 'first'), service)
  const second = await buildBundle(join(root, 'second'), service)
  assert.equal(first.digest, second.digest)
})

test('the selected service must authorize the product-free Coordinator function', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'fn-'))
  t.after(() => rm(root, { recursive: true }))
  const path = join(root, 'service.yaml')
  // The original preview also declares assess-permit.
  await assert.rejects(buildBundle(root, permit), /Coordinator-only/)
  for (const functions of [
    {},
    { [name]: { callers: { page: {} } } },
    { [name]: { callers: { coordinator: {} }, products: { breg: {} } } },
  ]) {
    await writeFile(
      path,
      JSON.stringify({ service: { publicService: 'review-a-permit' }, functions }),
    )
    await assert.rejects(buildBundle(root, path), /Coordinator-only/)
  }
})

test('the example function needs its Coordinator key in development', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'fn-'))
  t.after(() => rm(root, { recursive: true }))
  const service = await digestService(root)
  const pin = await buildBundle(root, service)
  const manifest = JSON.parse(await readFile(join(pin.directory, 'manifest.json'), 'utf8'))
  assert.equal(manifest.serviceId, 'review-a-permit')
  assert.equal(
    manifest.declarationDigest,
    createHash('sha256')
      .update(await readFile(service))
      .digest('hex'),
  )
  const key = randomBytes(32).toString('base64url')
  await assert.rejects(startPreview(pin.directory, '0'.repeat(64), key, 0), /pin/)
  const host = await startPreview(pin.directory, pin.digest, key, 0)
  t.after(() => host.close())
  const call = (body, headers) =>
    fetch(`${host.origin}/functions/${name}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body),
    })
  assert.equal((await call(application, {})).status, 401)
  assert.equal((await call(application, { authorization: 'Bearer invalid' })).status, 401)
  const headers = { authorization: `Bearer ${key}` }
  assert.equal((await call({}, headers)).status, 400)
  const response = await call(application, headers)
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { digest })
})

test('a valid declaration cannot substitute different handler code in this lab', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'fn-'))
  t.after(() => rm(root, { recursive: true }))
  const service = await digestService(root)
  await writeFile(join(dirname(service), 'functions', name, 'index.ts'), 'export {}')
  await assert.rejects(buildBundle(root, service), /reviewed permit digest/)
})

// The reference listener trusts gateway admission. Only synthetic, pre-admitted
// metadata enters this private socket. The function has no downstream authority.
test('the same binding runs behind the reference host private listener', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'fn-'))
  t.after(() => rm(root, { recursive: true }))
  const pin = await buildBundle(root, await digestService(root))
  const socketPath = join(root, 'f.sock')
  const options = {
    functionsListen: `unix:${socketPath}`,
    pagesPort: 0,
    productsUrl: `unix:${join(root, 'unused')}`,
    publicOrigin: 'https://example.invalid',
    report() {},
  }
  await assert.rejects(startHost(pin.directory, '0'.repeat(64), options), /pin/)
  const host = await startHost(pin.directory, pin.digest, options)
  t.after(() => host.close())
  function call(headers) {
    return new Promise((resolve, reject) => {
      const req = request(
        {
          socketPath,
          path: `/api/functions/${name}`,
          method: 'POST',
          headers: { 'content-type': 'application/json', ...headers },
        },
        async (response) => {
          let body = ''
          for await (const chunk of response) body += chunk
          resolve([response.statusCode, body])
        },
      )
      req.on('error', reject)
      req.end(JSON.stringify(application))
    })
  }
  const errors = t.mock.method(console, 'error', () => {})
  const [refused] = await call({})
  assert.equal(refused, 500)
  assert.equal(errors.mock.callCount(), 1)
  assert.match(errors.mock.calls[0].arguments[0], /without the platform's call headers/)
  errors.mock.restore()
  const caller = { kind: 'service', via: 'coordinator', role: null, clientId: 'synthetic' }
  const [status, body] = await call({
    'registry-call-id': randomBytes(16).toString('hex'),
    'registry-call-caller': Buffer.from(JSON.stringify(caller)).toString('base64url'),
    'registry-call-timeout': '5000',
  })
  assert.equal(status, 200)
  assert.deepEqual(JSON.parse(body), { digest })
})
