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
  allowedFunctionHostRoutes, allowedFunctionRegistryRoutes, functionHostRoutes, functionRegistrySocket, socketRoutes,
} from './function-host-routes.mjs'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const service = fileURLToPath(new URL('../../../../products/breg/acceptance/reviewed-evidence-journey', import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE

test('reviewed-source inputs pair the reviewer\'s tokens on the sender only', { skip: !yamlModule }, async t => {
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
    'session/secrets/staff-client', 'thunderid/secrets/REVIEWER_PASSWORD', 'breg/admin/secrets/runtime-database-url']) {
    assert.equal(statSync(join(root, path)).mode & 0o777, 0o600, path)
  }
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
  assert.equal(casework.contextProviders.registry.humanSourceAuthentication.audience, session.personAudience)
  assert.ok(breg.authentication.oidc.issuers.thunderid.allowedClients.includes(session.signIns.reviewer.clientId))

  // The source pair covers exactly the reviewer, over the edge's loopback
  // relay to Casework, on the sender's own port.
  const pairs = session.modules.filter(module => module.sourcePair)
  assert.equal(pairs.length, 1)
  const [module] = pairs
  assert.deepEqual(module.signIns, ['reviewer'])
  assert.deepEqual(module.sourcePair.sourceProfiles, { reviewer: 'reviewer' })
  assert.equal(module.sourcePair.sourceAudience, 'person')
  assert.equal(module.sourcePair.peer, 'http://127.0.0.1:8500/')
  assert.equal(module.sourcePair.peerTransport, 'controlled-loopback')
  assert.equal(session.senderListener, `127.0.0.1:${session.gateway.service.senderPort}`)
  assert.equal(casework.listener.bind, '127.0.0.1:8500')

  const edge = yaml('casework/edge.yaml').static_resources
  const upstreams = yaml('casework/upstreams.yaml').static_resources
  const functionRelay = yaml('casework/function-relay.yaml').static_resources
  assert.deepEqual(edge.listeners.map(item => item.name).sort(), ['admin-pages', 'app_tcp', 'issuer_https',
    'operator-pages', 'review-admin', 'review-tasks', 'to_pages', 'to_registry'])
  const peer = edge.listeners.find(item => item.name === 'review-tasks').address
  assert.deepEqual(peer, { socket_address: { address: '127.0.0.1', port_value: 8500 } })
  assert.deepEqual(upstreams.listeners.map(item => item.name).sort(), ['from_function_host', 'from_registry', 'review-tasks'])
  // The desk reaches only BReg from the function host's namespace.
  assert.deepEqual(functionRelay.listeners.map(item => item.name).sort(), ['admin-pages', 'from_pages', 'to_registry'])
  assert.deepEqual(functionHostRoutes(functionRelay), allowedFunctionHostRoutes)
  assert.deepEqual(socketRoutes(upstreams, functionRegistrySocket), allowedFunctionRegistryRoutes)
  for (const listener of [...upstreams.listeners, ...functionRelay.listeners].filter(item => item.address.pipe)) {
    assert.equal(listener.address.pipe.mode, 0o600, listener.name)
  }

  // Casework's side of the relay records whether the pair came, never more
  // than one character of the source authorization.
  const recorder = upstreams.listeners.find(item => item.name === 'review-tasks')
  const [log] = recorder.filter_chains[0].filters[0].typed_config.access_log
  const fields = Object.values(log.typed_config.log_format.json_format).join(' ')
  assert.deepEqual(fields.match(/%REQ\(REGISTRY-SOURCE-AUTHORIZATION\)[^%]*%/g), ['%REQ(REGISTRY-SOURCE-AUTHORIZATION):1%'])
  assert.doesNotMatch(fields, /AUTHORIZATION\)%|COOKIE/i)
})
