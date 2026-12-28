// SPDX-License-Identifier: Apache-2.0
// Local fixture using the SDK's own machine gateway, private host and call
// passes. Browser routes and product access are outside this exercise.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { bundleDigest, startHost } from '../../../../deploy/examples/business-registration/host.mjs'
import { createCallPasses, functionCallHeaders, startCallListener } from '../../../../clients/typescript/preview/call-pass.mjs'
import { manifestFunctionLimits, machineFunctions, readArtifact } from '../../../../clients/typescript/preview/config.mjs'
import { previewPolicy, startPreviewGateway } from '../../../../clients/typescript/preview/gateway.mjs'
import { startFunctionHost, functionHostAuthorizer } from '../../../../clients/typescript/preview/host.mjs'
import { createSessionGateway } from '../../../../clients/typescript/preview/session-gateway.mjs'

const [directory, expected, service, handler] = process.argv.slice(2)
const manifest = await readArtifact(join(directory, 'manifest.json'))
const { serviceId, preview, functions, declarationDigest, staticOutput } = manifest
const [{ id, entry }] = functions
assert.equal(serviceId, service)
assert.equal(id, handler)
const access = JSON.parse(await readFile(join(directory, 'access-report.json')))
assert.equal(access.declarationDigest, 'sha256:' + declarationDigest)
assert.equal(access.functions.length, 1)
const [grant] = access.functions
assert.equal(grant.id, id)
assert.deepEqual(grant.callers, { machine: { roles: [] }, coordinator: false })
assert.equal(grant.asService, undefined)
assert.deepEqual([grant.asCaller, grant.secrets, grant.connections, grant.outbound.hosts], [[], [], [], []])
assert.deepEqual(machineFunctions(manifest), [id])

// Check the deployed host's refusal even when the SDK label is identical.
const options = { functionsPort: 0, pagesPort: 0, publicOrigin: 'https://estimates.example.test',
  productsUrl: '127.0.0.1:1' }
const changed = expected.slice(0, -1) + (expected.endsWith('a') ? 'b' : 'a')
await assert.rejects(startHost(directory, changed, options), /bundle digest differs from the deployment pin/)
const reference = await startHost(directory, expected, options)
await reference.close()

// Load this checked export once. No watcher or generation updates. The
// preview gateway has its own machine bearer verifier and never uses a
// browser credential. Only the ephemeral issuer's public key enters it.
const checked = await bundleDigest(directory)
assert.equal(checked, expected)
const native = (await import(join(directory, entry))).default
assert.equal(native.name, id)
assert.equal(await bundleDigest(directory), checked)
const input = createInterface({ input: process.stdin })
const issuer = JSON.parse(await new Promise(resolve => input.once('line', resolve)))
const machine = { ...issuer, audience: 'urn:registry:service:' + serviceId + ':functions',
  functions: { [id]: { [serviceId + '-functions-caller']: { kind: 'machine', role: null } } } }
const passes = createCallPasses()
const internal = await startCallListener({ passes })
const functionLimits = manifestFunctionLimits(preview, functions)
const functionTimeouts = { [id]: functionLimits[id].timeoutSeconds * 1000 }
const context = { productsUrl: new URL(internal.origin).host, limits: functionLimits[id], secrets: {},
  connections: {}, serviceId, declarationDigest, bundleDigest: checked, log: () => {} }
const functionKey = randomBytes(32).toString('base64url')
const results = []
const handlers = new Map([[id, {
  notStarted: native.notStarted,
  async handle(request) {
    const callId = request.headers.get(functionCallHeaders.id)
    const key = request.headers.get('idempotency-key')
    const response = await native.handle(request, context)
    if (response.status === 200) results.push({ callId, key })
    return response
  },
}]])
const host = await startFunctionHost(handlers, { authorize: functionHostAuthorizer(functionKey, {}),
  coordinatorOnly: previewPolicy(preview).coordinatorFunctions, machineFunctions: new Set([id]),
  functionLimits, functionTimeouts })
// No page or register is provisioned. Their unused listeners fail closed.
const unavailable = 'http://127.0.0.1:1'
const session = createSessionGateway({ checkOrigin: unavailable, publicOrigin: unavailable })
const gateway = await startPreviewGateway({ origin: null, port: 0, application: host.origin,
  publicDirectory: join(directory, staticOutput), preview, declarationDigest, machine, session,
  productId: manifest.product.id, breg: unavailable, functionKey, functionTimeouts, functionLimits, passes })
console.log(JSON.stringify({ origin: gateway.origin, service: serviceId, handler: id, bundleDigest: 'sha256:' + checked }))
await new Promise(resolve => input.once('close', resolve))
await gateway.close()
await host.close()
await internal.close()
console.log(JSON.stringify(results))
