// A service's own functions run unchanged on the reference host, through the
// defineFunction binding each compiled function exports, as under rstack dev.
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { bundleDigest, startHost } from '../host.mjs'
import { clientPackage, permitReviewBundle } from './service-bundle.mjs'

const skip = !clientPackage && 'Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.'
const hostKey = 'synthetic-function-host-key-0123456789abcdef'
const person = 'synthetic.person.token'
const application = { applicationId: 'application-1', revisionId: 'revision-1', activity: 'Night roadworks', site: 'Harbour road' }

// A stub BReg that records each call's path, profile and bearer.
export async function stubBreg() {
  const calls = []
  const server = createServer((request, response) => {
    const url = new URL(request.url, 'http://stub')
    calls.push([request.method, url.pathname, url.searchParams.get('accessProfile'), request.headers.authorization ?? null])
    response.writeHead(200, { 'content-type': 'application/json' })
    response.end(JSON.stringify({ items: [{}, {}], pageInfo: { nextCursor: null } }))
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return { calls, origin: 'http://127.0.0.1:' + server.address().port, close: () => new Promise(resolve => server.close(resolve)) }
}

let scratch
let service
let breg
let host
let keyFile
const outcomes = []

before(async () => {
  if (skip) return
  scratch = await mkdtemp(join(tmpdir(), 'reference-functions-'))
  service = await permitReviewBundle(scratch)
  breg = await stubBreg()
  keyFile = join(scratch, 'function-host-key')
  await writeFile(keyFile, hostKey + '\n', { mode: 0o600 })
  host = await startHost(service.bundle, await bundleDigest(service.bundle), {
    functionsPort: 0, pagesPort: 0, coordinatorPort: 0, hostKeyFile: keyFile, bregOrigin: breg.origin,
    report: outcome => outcomes.push(outcome),
  })
})

after(async () => {
  await host?.close()
  await breg?.close()
  if (scratch) await rm(scratch, { recursive: true })
})

function call(origin, name, { authorization, body = application } = {}) {
  const headers = { 'content-type': 'application/json' }
  if (authorization) headers.authorization = authorization
  return fetch(origin + '/functions/' + name, { method: 'POST', headers, body: JSON.stringify(body) })
}

test('a page calls assess-permit with the person bearer', { skip }, async () => {
  const response = await call(host.functionsOrigin, 'assess-permit', { authorization: 'Bearer ' + person })
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { assessment: 'conditions' })
})

test('the Coordinator calls digest-application with the host key', { skip }, async () => {
  const response = await call(host.coordinatorOrigin, 'digest-application', { authorization: 'Bearer ' + hostKey })
  assert.equal(response.status, 200)
  assert.match((await response.json()).digest, /^sha256:[0-9a-f]{64}$/u)
})

test('a page cannot call a Coordinator-only function', { skip }, async () => {
  const response = await call(host.functionsOrigin, 'digest-application', { authorization: 'Bearer ' + person })
  assert.equal(response.status, 404)
})

test('the Coordinator listener admits only the host key', { skip }, async () => {
  for (const authorization of [undefined, 'Bearer ' + person, 'Bearer ' + hostKey + 'x', 'Basic ' + hostKey]) {
    const response = await call(host.coordinatorOrigin, 'digest-application', { authorization })
    assert.equal(response.status, 401, String(authorization))
  }
})

test('a page call reaches BReg with the person bearer, a Coordinator call never does', { skip }, async () => {
  const before = breg.calls.length
  const page = await call(host.functionsOrigin, 'list-records', { authorization: 'Bearer ' + person })
  assert.equal(page.status, 200)
  assert.deepEqual(await page.json(), { count: 2 })
  assert.deepEqual(breg.calls.slice(before), [['GET', '/v1/records/licences', 'licence-officer', 'Bearer ' + person]])
  const coordinator = await call(host.coordinatorOrigin, 'list-records', { authorization: 'Bearer ' + hostKey })
  assert.equal(coordinator.status, 403)
  assert.deepEqual(await coordinator.json(), { code: 'preview.coordinator-registry-authority-denied' })
  assert.equal(breg.calls.length, before + 1)
})

test('each call logs one outcome naming the function, its status and the caller kind', { skip }, async () => {
  outcomes.length = 0
  await call(host.functionsOrigin, 'assess-permit', { authorization: 'Bearer ' + person })
  await call(host.coordinatorOrigin, 'digest-application', { authorization: 'Bearer ' + hostKey })
  await call(host.functionsOrigin, 'digest-application', { authorization: 'Bearer ' + person })
  assert.deepEqual(outcomes, [
    { function: 'assess-permit', caller: 'page', status: 200 },
    { function: 'digest-application', caller: 'coordinator', status: 200 },
    { function: 'digest-application', caller: 'page', status: 404 },
  ])
})
