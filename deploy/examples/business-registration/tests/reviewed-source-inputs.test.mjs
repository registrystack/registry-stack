// Stage the reviewed-source inputs into a temporary directory and check the
// boundaries the runner relies on. REFERENCE_YAML_MODULE names the yaml
// package entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  allowedGatewayRegistryRoutes, functionHostRoutes, gatewayRegistrySocket, socketRoutes,
} from './function-host-routes.mjs'
import { sessionStoreBlockFindings, sessionStoreFindings } from './session-store-inputs.mjs'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const service = fileURLToPath(new URL('../../../../products/breg/acceptance/reviewed-evidence-journey', import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE

test('reviewed-source inputs send human BReg reads only through the review door', { skip: !yamlModule }, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const root = mkdtempSync(join(tmpdir(), 'reviewed-source-inputs-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'trust'))
  writeFileSync(join(root, 'trust/postgres-ca.pem'), 'synthetic CA\n')

  const staged = spawnSync('node', [join(recipe, 'reviewed-source/prepare-inputs.mjs'), root, yamlModule, service],
    { encoding: 'utf8' })
  assert.equal(staged.status, 0, staged.stderr)
  assert.equal(staged.stdout, '', 'Staging prints nothing.')
  const read = path => readFileSync(join(root, path), 'utf8')
  const yaml = path => parse(read(path))

  for (const path of ['breg/admin/secrets/producer-jwk', 'casework/admin/secrets/context-client-key',
    'session/secrets/staff-client', 'thunderid/secrets/REVIEWER_PASSWORD', 'breg/admin/secrets/runtime-database-url',
    'identity/identity-deployment.yaml', 'session.yaml']) {
    assert.equal(statSync(join(root, path)).mode & 0o777, 0o600, path)
  }
  assert.deepEqual(sessionStoreFindings(root), [])
  assert.deepEqual(sessionStoreBlockFindings(yaml('session.yaml')), [])
  // The issuer keeps only public keys; BReg and Casework each hold their own
  // machine client's private key.
  for (const [id, holder] of [['registry-producer', 'breg/admin/secrets/producer-jwk'],
    ['context-status', 'casework/admin/secrets/context-client-key']]) {
    const { keys } = JSON.parse(read(`identity/clients/${id}.jwks.json`))
    assert.deepEqual(keys.map(key => [key.kid, 'd' in key]), [[id, false]])
    assert.equal(JSON.parse(read(holder)).kid, id)
  }

  assert.equal(readlinkSync(join(root, 'identity/service.yaml')), join(service, 'service.yaml'))
  // The issuer projects the principal claim every profile of the service reads.
  for (const [name, role] of Object.entries(yaml('identity/service.yaml').roles)) {
    assert.ok(role.claims?.includes('registry_principal'), name)
  }

  // One audience names the source for BReg, Session and Casework.
  const session = yaml('session.yaml')
  const breg = yaml('breg/admin/runtime.yaml')
  const casework = yaml('casework/admin/runtime.yaml')
  assert.equal(breg.authentication.oidc.issuers.thunderid.audience, session.personAudience)
  assert.ok(breg.authentication.oidc.issuers.thunderid.allowedClients.includes(session.signIns.reviewer.clientId))
  const provider = casework.contextProviders.registry
  assert.equal(provider.baseUrl, 'http://127.0.0.1:8100')
  assert.deepEqual(provider.humanSourceReads, {
    mode: 'session', readUrl: 'http://127.0.0.1:8601/source/', accessProfile: 'reviewer',
  })
  assert.ok(!('humanSourceAuthentication' in provider))
  assert.ok(session.modules.every(module => !('sourcePair' in module)))
  const reads = session.modules.filter(module => module.sourceReads)
  assert.equal(reads.length, 1)
  const [module] = reads
  assert.deepEqual(module.signIns, ['reviewer'])
  assert.deepEqual(module.sourceReads, {
    sourceAudience: 'person', sourceProfiles: { reviewer: 'reviewer' }, upstream: 'registry',
  })
  assert.equal(session.reviewCheckListener, '127.0.0.1:8125')
  assert.equal(session.gateway.service.reviewCheckPort, 8125)
  assert.deepEqual(session.gateway.internalDoors, { review: 'unix:/run/registry/doors/review/review.sock' })
  assert.ok(!('senderListener' in session))
  assert.ok(!('senderPort' in session.gateway.service))
  assert.equal(casework.listener.bind, '127.0.0.1:8500')

  const edge = yaml('casework/edge.yaml').static_resources
  const upstreams = yaml('casework/upstreams.yaml').static_resources
  const caseworkRelay = yaml('casework/isolated-review-relay.yaml').static_resources
  const functionRelay = yaml('casework/function-relay.yaml').static_resources
  assert.deepEqual(edge.listeners.map(item => item.name).sort(), ['admin-pages', 'app_tcp', 'issuer_https',
    'operator-pages', 'review-admin', 'review-tasks', 'to_pages', 'to_registry'])
  const peer = edge.listeners.find(item => item.name === 'review-tasks').address
  assert.deepEqual(peer, { socket_address: { address: '127.0.0.1', port_value: 8500 } })
  assert.deepEqual(upstreams.listeners.map(item => item.name).sort(), ['from_registry', 'review-tasks', 'to_casework'])
  // The desk reaches only BReg from the function host's namespace.
  assert.deepEqual(functionRelay.listeners.map(item => item.name).sort(), ['admin-pages', 'from_pages'])
  assert.deepEqual(functionHostRoutes(functionRelay), [])
  assert.deepEqual(socketRoutes(upstreams, gatewayRegistrySocket), allowedGatewayRegistryRoutes)
  for (const listener of [...upstreams.listeners, ...functionRelay.listeners, ...caseworkRelay.listeners].filter(item => item.address.pipe)) {
    assert.equal(listener.address.pipe.mode, 0o600, listener.name)
  }

  assert.deepEqual(caseworkRelay.listeners.map(item => item.name).sort(), ['casework-api', 'casework-to-registry', 'review-door'])
  const relay = caseworkRelay.listeners.find(item => item.name === 'review-door')
  assert.deepEqual(relay.address, { socket_address: { address: '127.0.0.1', port_value: 8601 } })
  const clusterName = relay.filter_chains[0].filters[0].typed_config.cluster
  const cluster = caseworkRelay.clusters.find(item => item.name === clusterName)
  const targets = cluster.load_assignment.endpoints.flatMap(item =>
    item.lb_endpoints.map(endpoint => endpoint.endpoint.address))
  assert.deepEqual(targets, [{ pipe: { path: '/run/registry/doors/review/review.sock' } }])

  // Record only presence of the primary and source headers at Casework.
  const recorder = upstreams.listeners.find(item => item.name === 'review-tasks')
  const [log] = recorder.filter_chains[0].filters[0].typed_config.access_log
  const fields = Object.values(log.typed_config.log_format.json_format).join(' ')
  assert.match(fields, /%REQ\(AUTHORIZATION\):1%/i)
  assert.match(fields, /%REQ\(REGISTRY-SOURCE-AUTHORIZATION\):1%/i)
  assert.doesNotMatch(fields, /AUTHORIZATION\)%|COOKIE/i)
})
