// Augment the cluster's business-registration fixture with the maintained
// reviewed-source record, action and Casework policy.
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync } from 'node:crypto'
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [yaml, recipe, source, project, config] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const read = async path => parse(await readFile(path, 'utf8'))
const write = (path, value) => writeFile(path, stringify(value, { aliasDuplicateObjects: false }), { mode: 0o600 })
const digest = bytes => 'sha256:' + createHash('sha256').update(bytes).digest('hex')
const stage = relative => join(config, relative)
const registryPath = join(project, 'registry.yaml')
const registry = await read(registryPath)
const reviewed = await read(join(source, 'registry/registry.yaml'))
const profiles = { operator: 'human', reviewer: 'human', 'review-status': 'service' }
for (const [id, actorKind] of Object.entries(profiles)) {
  const profile = reviewed.accessProfiles[id]
  Object.assign(profile, {
    actorKind, principalClaim: 'sub',
    requesterClients: [actorKind === 'human' ? 'business-registrar' : 'context-status'],
  })
  delete profile.default
  delete profile.requiredPurposes
  registry.accessProfiles[id] = profile
}
for (const section of ['datasets', 'recordTypes', 'vocabularies', 'actions', 'reviewAuthorities']) {
  for (const [id, value] of Object.entries(reviewed[section])) {
    registry[section] ??= {}
    assert.ok(!Object.hasOwn(registry[section], id), 'Conflicting review fixture member: ' + id)
    registry[section][id] = value
  }
}
const proposal = registry.actions['correct-status'].execution.proposal
delete proposal.hooks
await write(registryPath, registry)

const policyDir = stage('casework/project')
const policyPath = join(policyDir, 'casework.yaml')
const policy = await read(policyPath)
const review = await read(join(source, 'casework/casework.yaml'))
policy.contextProviders = review.contextProviders
policy.queues.reviews = review.queues.reviews
policy.reviewPolicies['status-review'] = review.reviewPolicies['status-review']
policy.trustedProducers.registry = { ...review.trustedProducers.registry, trustedInitiatorPrincipalClaim: 'sub' }
await cp(join(source, 'casework/schemas'), join(policyDir, 'schemas'), { recursive: true })
const breg = await read(join(recipe, 'reviewed-source/breg-runtime.yaml'))
const casework = await read(join(recipe, 'reviewed-source/casework-runtime.yaml'))
const issuer = breg.authentication.oidc.issuers.thunderid.issuer
policy.trustedProducers.registry.issuer = issuer
policy.trustedProducers.registry.trustedInitiatorIssuer = issuer
await write(policyPath, policy)

const identity = await read(stage('identity-deployment.yaml'))
const servicePath = join(project, '..', 'service.yaml')
const serviceSource = await readFile(servicePath, 'utf8')
const service = parse(serviceSource)
await cp(policyDir, join(project, '..', 'casework'), { recursive: true })
service.products.casework = { path: 'casework' }
service.roles = (await read(stage('service.yaml'))).roles
const caseworkAudience = 'urn:example:standalone-decision'
const keys = [
  ['registry-producer', 'casework-requester', 'breg/admin/secrets', 'producer-jwk'],
  ['context-status', 'review-status', 'casework/admin/secrets', 'context-client-key'],
]
identity.clients = []
await mkdir(stage('review-keys'))
for (const [id, role, directory, file] of keys) {
  const key = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const publicJwksFile = `review-keys/${id}.json`
  const meta = { kid: id, alg: 'ES256', use: 'sig' }
  identity.clients.push({ id, roles: [role], publicJwksFile })
  await writeFile(stage(publicJwksFile), JSON.stringify({ keys: [{ ...key.publicKey.export({ format: 'jwk' }), ...meta }] }), { mode: 0o600 })
  await writeFile(stage(join(directory, file)), JSON.stringify({ ...key.privateKey.export({ format: 'jwk' }), ...meta }), { mode: 0o600 })
}
await writeFile(stage('breg/admin/secrets/producer-client-id'), 'registry-producer', { mode: 0o600 })
await writeFile(stage('casework/admin/secrets/context-client-id'), 'context-status', { mode: 0o600 })
for (const [id, actorKind] of Object.entries(profiles)) {
  service.roles[id] = { actorKind, accessProfiles: { breg: [id] } }
}
const registrar = identity.sessionApps.find(app => app.id === 'business-registrar')
registrar.roles.push('operator', 'reviewer')
for (const user of identity.users.filter(user => user.roles.includes('registrar'))) {
  user.roles = [...new Set([...user.roles, 'operator', 'reviewer', 'casework-staff'])]
}
await write(stage('identity-deployment.yaml'), identity)
await write(servicePath, service)

// The preview client generates Proposal methods for the operator's start route.
const devPath = join(project, '..', 'dev.yaml')
const dev = await read(devPath)
const { actor, actors, breg: registrarRoutes, ...preview } = dev.preview
dev.audiences.casework = caseworkAudience
dev.people.registrar.roles.push('casework-staff')
dev.people.operator = {
  subject: '00000000-0000-4000-8000-000000000203', client: registrar.id, roles: ['operator'],
}
dev.preview = { ...preview, actors: {
  ...(actors ?? { [actor]: { breg: registrarRoutes } }),
  operator: { breg: { post: ['/v1/actions/correct-status/proposals'] } },
} }
await write(devPath, dev)

for (const target of ['breg/admin/runtime.yaml', 'breg/identity-runtime.yaml', 'breg/rehearsal/runtime.yaml']) {
  const runtime = await read(stage(target))
  runtime.reviewAuthorities = breg.reviewAuthorities
  runtime.reviewAuthorities.casework.privateKeyJwt.resource = caseworkAudience
  runtime.authentication.oidc.issuers.thunderid.allowedClients.push('context-status')
  await write(stage(target), runtime)
}
for (const file of ['producer-client-id', 'producer-jwk']) {
  await cp(stage('breg/admin/secrets/' + file), stage('breg/rehearsal/secrets/' + file))
}
for (const target of ['casework/admin/runtime.yaml', 'casework/identity-runtime.yaml']) {
  const runtime = await read(stage(target))
  runtime.authentication.oidc.issuers.thunderid.allowedClients =
    ['business-registrar', 'casework-admin', 'registry-producer']
  runtime.contextProviders = casework.contextProviders
  const binding = runtime.contextProviders.registry
  binding.baseUrl = 'http://127.0.0.1:8102'
  binding.resource = identity.personAudience
  await write(stage(target), runtime)
}

const session = await read(stage('session.yaml'))
// Bind the chart fixture to its enriched service while checking the authored source digest.
assert.equal(session.functions.declarationDigest, digest(serviceSource), 'The Compose functions declaration digest is stale.')
session.functions.declarationDigest = digest(await readFile(servicePath))
session.reviewCheckListener = '127.0.0.1:8125'
session.gateway.service.reviewCheckPort = 8125
session.gateway.internalDoors.review = 'unix:/run/registry/doors/review/review.sock'
session.signIns.registrar.scopes.push('registry:generic:operate', 'registry:review')
const tasks = session.modules.find(module => module.id === 'reviewer-tasks')
tasks.signIns = ['registrar']
tasks.sourceReads = { sourceAudience: 'person', sourceProfiles: { registrar: 'reviewer' }, upstream: 'registry' }
session.modules.push({
  id: 'review-admin', product: 'casework', prefix: '/casework-admin/', audience: caseworkAudience,
  signIns: ['casework-admin'], upstream: { cluster: 'review-admin', prefixRewrite: '/' },
})
await write(stage('session.yaml'), session)
