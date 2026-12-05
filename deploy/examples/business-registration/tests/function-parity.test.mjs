// The reference host and the rstack dev function host answer the same calls alike, so the
// two cannot drift. Both serve one exported bundle against one stub BReg: the dev host
// through the client package's own startFunctionHost, the way its run.mjs prepares each
// function, and the reference host through its page and Coordinator listeners.
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { bundleDigest, startHost } from '../host.mjs'
import { clientPackage, permitReviewBundle, stubBreg } from './service-bundle.mjs'

const skip = !clientPackage && 'Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.'
const hostKey = 'synthetic-function-host-key-0123456789abcdef'
const person = 'Bearer synthetic.person.token'
const application = { applicationId: 'application-1', revisionId: 'revision-1', activity: 'Night roadworks', site: 'Harbour road' }
const json = body => JSON.stringify(body)

// Each case: the caller kind, the function, the body and, for a refused caller, its bearer.
const cases = [
  ['page', 'assess-permit', json({ activity: 'Night roadworks', site: 'Harbour road' })],
  ['page', 'assess-permit', json({ activity: 'Fence repair', site: 'Back garden' })],
  ['page', 'assess-permit', json({ activity: 'x'.repeat(161), site: 'Harbour road' })],
  ['page', 'assess-permit', 'not JSON'],
  ['page', 'assess-permit', json({ padding: 'x'.repeat(40_000) })],
  ['page', 'assess-permit', json({ activity: 'Fence repair' }), null],
  ['page', 'list-records', '{}'],
  ['page', 'digest-application', json(application)],
  ['page', 'unknown', '{}'],
  ['coordinator', 'digest-application', json(application)],
  ['coordinator', 'digest-application', json({ ...application, revisionId: '' })],
  ['coordinator', 'assess-permit', json({ activity: 'Road closure', site: 'Harbour road' })],
  ['coordinator', 'list-records', '{}'],
  ['coordinator', 'unknown', '{}'],
  ['coordinator', 'digest-application', json(application), person],
  ['coordinator', 'digest-application', json(application), null],
]

let scratch
let breg
let reference
let development

before(async () => {
  if (skip) return
  scratch = await mkdtemp(join(tmpdir(), 'reference-parity-'))
  const { bundle, manifest } = await permitReviewBundle(scratch)
  breg = await stubBreg()
  const keyFile = join(scratch, 'function-host-key')
  await writeFile(keyFile, hostKey + '\n', { mode: 0o600 })
  reference = await startHost(bundle, await bundleDigest(bundle), {
    functionsPort: 0, pagesPort: 0, coordinatorPort: 0, hostKeyFile: keyFile, bregOrigin: breg.origin, report: () => {},
  })

  // The rstack dev side, prepared as clients/typescript/preview/run.mjs prepares it.
  const preview = pathToFileURL(join(clientPackage, 'preview') + '/')
  const { functionHostAuthorizer, startFunctionHost } = await import(new URL('host.mjs', preview).href)
  const { previewPolicy } = await import(new URL('gateway.mjs', preview).href)
  const products = Object.freeze({ [manifest.product.id]: Object.freeze({ baseUrl: breg.origin }) })
  const handlers = new Map()
  for (const name of manifest.functions) {
    const { default: createHandler } = await import(pathToFileURL(join(bundle, 'functions', name + '.mjs')).href)
    handlers.set(name, await createHandler({ products }))
  }
  development = await startFunctionHost(handlers, {
    authorize: functionHostAuthorizer(hostKey),
    coordinatorOnly: previewPolicy(manifest.preview).coordinatorFunctions,
  })
  assert.deepEqual(JSON.parse(await readFile(join(bundle, 'manifest.json'), 'utf8')).preview.coordinatorFunctions, ['digest-application'])
})

after(async () => {
  await reference?.close()
  await development?.close()
  await breg?.close()
  if (scratch) await rm(scratch, { recursive: true })
})

// The answer and the BReg calls one call makes on one host.
async function answer(origin, name, body, headers) {
  const before = breg.calls.length
  const response = await fetch(origin + '/functions/' + name, {
    method: 'POST', body, headers: { 'content-type': 'application/json', ...headers },
  })
  return { status: response.status, body: await response.text(), breg: breg.calls.slice(before) }
}

// rstack dev's gateway relays a page call with the person's bearer and names the run key in
// its own header. Session's gateway relays it to the reference host's page listener with the
// person's bearer alone. The Coordinator presents the key as its bearer to either host.
// One host at a time, so each answer's BReg calls are its own.
async function both(caller, name, body, refused) {
  const bearer = refused === undefined ? (caller === 'page' ? person : 'Bearer ' + hostKey) : refused
  const authorization = bearer === null ? {} : { authorization: bearer }
  if (caller === 'page') {
    return [
      await answer(development.origin, name, body, { ...authorization, 'x-registry-preview-function': hostKey }),
      await answer(reference.functionsOrigin, name, body, authorization),
    ]
  }
  return [
    await answer(development.origin, name, body, authorization),
    await answer(reference.coordinatorOrigin, name, body, authorization),
  ]
}

test('each call answers alike on the rstack dev function host and the reference host', { skip }, async () => {
  const seen = new Set()
  for (const [caller, name, body, refused] of cases) {
    const label = [caller, name, body.slice(0, 40), refused].join(' ')
    const [dev, ref] = await both(caller, name, body, refused)
    assert.deepEqual(ref, dev, label)
    seen.add(dev.status)
  }
  // The cases reach every answer class both hosts give.
  assert.deepEqual([...seen].sort(), [200, 400, 401, 403, 404])
})

test('a page call reaches BReg with the person bearer on both hosts', { skip }, async () => {
  const [dev, ref] = await both('page', 'list-records', '{}')
  const expected = [['GET', '/v1/records/licences', 'licence-officer', person]]
  assert.deepEqual(dev.breg, expected)
  assert.deepEqual(ref.breg, expected)
})
