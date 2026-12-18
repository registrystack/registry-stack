import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { chmod, copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { functionRouteDifferences } from './routes.mjs'
import { businessStreamNames } from './service-bundle.mjs'
import { caseworkRoles, intakeClient, reviewFunction, withIntakeProducer } from './stage-casework-preview.mjs'
import { writeSessionStoreInputs } from './session-store-inputs.mjs'

import {
  applyClaimSession, claimantExchangeClient, claimantIssuer, claimServiceClient, issuerService, proofReaderClient,
  proofReaderRole, registrarOnly, stewardClient,
} from './claim-config.mjs'

const [profile, root, yamlPath, previewProject, bundle, claimFlag] = process.argv.slice(2)
const claim = claimFlag === '--claim'
const { parse, stringify } = await import(pathToFileURL(yamlPath))
const recipe = new URL('../', import.meta.url)
const read = async file => parse(await readFile(file, 'utf8'))
const write = async (path, value) => writeFile(join(root, path), value, { mode: 0o600 })
const yaml = (path, value) => write(path, stringify(value, { aliasDuplicateObjects: false }))
const random = () => randomBytes(32).toString('hex')
const issuer = 'https://identity.reference.test:9443'
const app = 'https://127.0.0.1:8443'
const reviewAudience = 'urn:example:standalone-decision'
const producer = 'casework-fixture-requester'

const bootstrap = random()
const databasePassword = random()
const admin = random()
const secretFiles = {
  DB_CONFIG_PASSWORD: databasePassword,
  REGISTRAR_CLIENT_SECRET: random(),
  REGISTRAR_PASSWORD: random(),
  SECOND_REGISTRAR_PASSWORD: random(),
}
if (claim) {
  secretFiles.STEWARD_CLIENT_SECRET = random()
  secretFiles.STEWARD_PASSWORD = random()
  await mkdir(join(root, 'claimant'), { mode: 0o700, recursive: true })
  const credential = random()
  await write('session/secrets/claimant-provider-client', credential)
  await write('claimant/client-secret', credential)
}
if (profile === 'casework') {
  secretFiles.CASEWORK_ADMIN_CLIENT_SECRET = random()
  secretFiles.ADMIN_REVIEW_PASSWORD = random()
}
await write('postgres/bootstrap-password', bootstrap)
await write('postgres/thunderid-password', databasePassword)
await write('thunderid/bootstrap-secrets/DB_CONFIG_PASSWORD', databasePassword)
await write('thunderid/bootstrap-secrets/ADMIN_PASSWORD', admin)
for (const [name, value] of Object.entries(secretFiles)) {
  await write('thunderid/secrets/' + name, value)
  if (name.endsWith('_PASSWORD') && name !== 'DB_CONFIG_PASSWORD') await write('browser-passwords/' + name, value)
}
await write('session/secrets/registrar-client', secretFiles.REGISTRAR_CLIENT_SECRET)
await write('session/secrets/audit-key', random())
const callContext = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const callContextKey = { alg: 'ES256', use: 'sig', kid: randomUUID() }
await write('session/secrets/call-context.jwk', JSON.stringify({
  ...callContext.privateKey.export({ format: 'jwk' }), ...callContextKey,
}))
await writeSessionStoreInputs(root, write)
if (claim) {
  // The pinned ThunderID PostgreSQL certificate reference column is 36
  // characters. The generated claim service client is 41 characters.
  // Use ThunderID's shipped SQLite fixture for this isolated issuer.
  const thunder = await read(new URL('thunderid.yaml', recipe))
  thunder.database = Object.fromEntries(Object.entries({
    config: 'configdb', entity: 'entitydb', runtime_transient: 'runtime_transient', runtime_persistent: 'runtime_persistent',
  }).map(([name, file]) => [name, { type: 'sqlite', sqlite: { path: 'database/' + file + '.db' } }]))
  await yaml('thunderid/bootstrap.yaml', thunder)
} else {
  await copyFile(new URL('thunderid.yaml', recipe), join(root, 'thunderid/bootstrap.yaml'))
}

const databaseUrl = (user, password, database) => `postgresql://${user}:${password}@postgres:5432/${database}`
const adminDatabaseUrl = databaseUrl('postgres', bootstrap, 'postgres')
const mapping = await read(join(root, 'connections.yaml')).catch(error => {
  if (error.code === 'ENOENT') return undefined
  throw new Error('Could not read connections.yaml.')
})
const manifest = bundle ? await read(join(bundle, 'manifest.json')) : undefined
// The service store is always a provided database, so it needs the same file.
if (Object.values(mapping?.connections ?? {}).some(connection => connection.provided === true) ||
    manifest?.store !== undefined) {
  await mkdir(join(root, 'connections-admin'), { mode: 0o700 })
  await write('connections-admin/admin-database-url', adminDatabaseUrl)
}

async function runtimeFiles(product, area, database, runtime, localFiles = true) {
  const relative = `${product}/${area}`
  const secrets = relative + '/secrets'
  const role = database.replaceAll('-', '_')
  await mkdir(join(root, secrets), { recursive: true })
  await write(secrets + '/runtime-database-url', databaseUrl(role + '_runtime', random(), database))
  await write(secrets + '/migration-database-url', databaseUrl(role + '_migration', random(), database))
  await write(secrets + '/admin-database-url', adminDatabaseUrl)
  await write(secrets + '/audit-key', random())
  const ca = join(root, secrets, 'database-ca')
  await copyFile(join(root, 'trust/postgres-ca.pem'), ca)
  await chmod(ca, 0o600)
  if (product === 'breg') {
    await write(secrets + '/cursor-key', random())
    runtime.database.roles = { runtime: role + '_runtime', migration: role + '_migration' }
    if (runtime.authentication.callContext) {
      await write(secrets + '/call-context-jwks', JSON.stringify({
        keys: [{ ...callContext.publicKey.export({ format: 'jwk' }), ...callContextKey }],
      }))
    }
  }
  await yaml(relative + '/runtime.yaml', runtime)
  if (localFiles) {
    const host = structuredClone(runtime)
    host.package.root = join(root, relative, 'package')
    host.secretProviders.file.root = join(root, secrets)
    await yaml(product + '/identity-runtime.yaml', host)
  }
}

const breg = await read(new URL('breg-runtime.yaml', recipe))
if (claim) {
  const provider = breg.authentication.oidc.issuers.thunderid
  provider.allowedClients.push(claimantExchangeClient, claimServiceClient, stewardClient, proofReaderClient)
  provider.clientActorKinds = {
    'business-registrar': 'human', [claimantExchangeClient]: 'human',
    [claimServiceClient]: 'service', [stewardClient]: 'human', [proofReaderClient]: 'service',
  }
  // The claim run hands generation the Session runtime, so BReg must verify
  // the call contexts Session signs for it. `app` is Session's publicOrigin.
  breg.authentication.callContext = {
    trustDomain: app, jwksSource: { type: 'static', documentRef: 'secret:file/call-context-jwks' },
  }
}
await runtimeFiles('breg', 'admin', 'business', breg)
const rehearsal = structuredClone(breg)
rehearsal.identity.databaseId = 'business-schema-test'
rehearsal.listener.bind = '127.0.0.1:0'
rehearsal.audit.path = '/run/rehearsal/audit.jsonl'
rehearsal.authentication.oidc.issuers.thunderid.jwksSource = { type: 'static', documentRef: 'secret:file/oidc-jwks' }
await runtimeFiles('breg', 'rehearsal', 'business_schema_test', rehearsal, false)
await mkdir(join(root, 'breg/rehearsal/package'))

const jwtPart = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const kid = 'schema-test'
const jwk = { ...publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid }
const now = Math.floor(Date.now() / 1000)
const claims = {
  iss: issuer, aud: 'urn:example:business-register',
  sub: '00000000-0000-4000-8000-000000000201', iat: now, exp: now + 1800,
  jti: randomUUID(), client_id: 'business-registrar', azp: 'business-registrar',
  registry_actor_kind: 'human', registry_office: 'central', scope: 'registry:business:register',
}
const unsigned = jwtPart({ alg: 'RS256', kid, typ: 'at+jwt' }) + '.' + jwtPart(claims)
await write('breg/rehearsal/secrets/oidc-jwks', JSON.stringify({ keys: [jwk] }))
await write('breg/rehearsal/secrets/test-token', unsigned + '.' + sign('sha256', Buffer.from(unsigned), privateKey).toString('base64url'))
const journeys = await read(join(previewProject, 'tests/journeys.yaml'))
await yaml('breg/rehearsal/credentials.yaml', {
  apiVersion: 'id.registrystack.org/formats/breg/schema-test-credentials/v1',
  kind: 'BRegSchemaTestCredentials',
  bindings: journeys.journeys.flatMap(journey => journey.steps.map(step => ({
    journeyId: journey.id, stepId: step.id, credential: { type: 'bearer', tokenRef: 'secret:file/test-token' },
  }))),
})

const identity = await read(new URL('identity-deployment.yaml', recipe))
// Identity generation reads the roles beside identity-deployment.yaml. They
// come from the preview's own service.yaml, so the issuer cannot drift from it.
const servicePath = join(previewProject, '..', 'service.yaml')
const declarationBytes = await readFile(servicePath, 'utf8')
const declaration = parse(declarationBytes)
const projected = !claim && declaration.functions['claim-business'] !== undefined
// The Casework profile's staged preview adds the function that opens a review.
const reviewed = profile === 'casework' && declaration.functions[reviewFunction] !== undefined
if (projected) registrarOnly(declaration)
const { apiVersion, kind, roles } = declaration
const service = { apiVersion, kind, roles }
const session = await read(new URL('session.yaml', recipe))
if (claim) {
  applyClaimSession(session)
  await mkdir(join(root, 'claim-authorization'), { mode: 0o700 })
  identity.clients = [{
    id: proofReaderClient, publicJwksFile: 'claim-authorization/proof-reader.jwks.json', roles: [proofReaderRole],
    claims: { registry_office: 'central' },
  }]
  const key = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const metadata = { kid: proofReaderClient, alg: 'ES256', use: 'sig' }
  await write('claim-authorization/proof-reader.jwks.json', JSON.stringify({
    keys: [{ ...key.publicKey.export({ format: 'jwk' }), ...metadata }],
  }))
  await write('claim-authorization/proof-reader.jwk', JSON.stringify({ ...key.privateKey.export({ format: 'jwk' }), ...metadata }))
  // The disposable steward issues the proof through the normal BReg Action.
  identity.sessionApps.push({
    id: stewardClient, clientSecretRef: 'secret:env/STEWARD_CLIENT_SECRET', origin: app,
    redirectUris: [app + '/session/callback'], postLogoutRedirectUris: [app + '/session/signed-out'],
    products: ['breg'], tokenAttributes: ['registry_actor_kind', 'registry_office'], roles: ['claim-steward-fixture'],
  })
  identity.sessionExchangeClients = [{
    id: claimantExchangeClient, identityProvider: claimantIssuer, products: ['breg'], roles: [],
  }]
  identity.users.push({
    id: 'reference-steward', username: 'reference-steward', email: 'reference-steward@example.invalid',
    passwordRef: 'secret:env/STEWARD_PASSWORD', roles: ['claim-steward-fixture'],
  })
  session.signIns[stewardClient] = {
    clientId: stewardClient, clientSecretRef: 'secret:file/steward-client', scopes: ['registry:business:claim:manage'],
  }
  session.modules[0].signIns.push(stewardClient)
  session.pages.push({
    prefix: '/steward-fixture/', signIn: stewardClient, upstream: { cluster: 'steward-pages', prefixRewrite: '/' },
  })
  await write('session/secrets/steward-client', secretFiles.STEWARD_CLIENT_SECRET)
}
if (profile === 'coordinator') {
  const config = await read(new URL('coordinator/session-functions.yaml', recipe))
  session.machineCheckListener = config.machineCheckListener
  session.gateway.service.machineCheckPort = 8123
  session.functions = { ...config.functions, declarationDigest: manifest ? `sha256:${manifest.declarationDigest}` : session.functions.declarationDigest }
  identity.publicOrigin = app
  identity.clients = [{
    id: 'reference-coordinator-functions', coordinatorProject: 'reference-coordinator',
    publicJwksFile: 'coordinator-client.jwks.json', roles: [],
  }]
  const key = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const metadata = { kid: 'reference-coordinator-functions', alg: 'ES256', use: 'sig' }
  await write('coordinator-client.jwks.json', JSON.stringify({ keys: [{ ...key.publicKey.export({ format: 'jwk' }), ...metadata }] }))
  await mkdir(join(root, 'coordinator'), { recursive: true })
  await write('coordinator/machine-client.jwk', JSON.stringify({ ...key.privateKey.export({ format: 'jwk' }), ...metadata }))
}
if (profile === 'breg' && !claim && mapping?.connections?.ledger &&
    businessStreamNames.every(name => Object.hasOwn(declaration.functions, name))) {
  // Only the fixture routes are needed here. After identity generation,
  // rstack service session-functions replaces the entire functions block.
  for (const name of businessStreamNames) {
    session.functions.entries[name] = {
      prefix: '/api/functions/' + name, callers: { page: { signIns: ['registrar'] } },
    }
  }
}
if (reviewed) {
  // After identity generation, rstack service session-functions replaces the entire functions block.
  session.functions.entries[reviewFunction] = {
    prefix: '/api/functions/' + reviewFunction, callers: { page: { signIns: ['registrar'] } },
  }
}
const routeDifferences = functionRouteDifferences(session, declaration)
if (routeDifferences.length) {
  throw new Error('session.yaml must forward exactly the declared browser functions: ' + routeDifferences.join('; '))
}
if (profile === 'casework') {
  session.functions.declarationDigest = 'sha256:' + createHash('sha256').update(declarationBytes).digest('hex')
  const runtime = await read(new URL('casework/runtime.yaml', recipe))
  if (reviewed) runtime.authentication.oidc.issuers.thunderid.allowedClients.push(intakeClient)
  await runtimeFiles('casework', 'admin', 'reference_casework', runtime)
  let managed = await read(new URL('../../../products/casework/examples/standalone-decision/casework.yaml', recipe))
  Object.assign(managed.trustedProducers.requester, { issuer, subject: producer })
  // The runner replaces the intake subject with the generated client's once the issuer exists.
  if (reviewed) managed = withIntakeProducer(managed, { issuer, subject: intakeClient })
  await yaml('casework/project/casework.yaml', managed)

  // The staged review declaration already carries these roles.
  if (!reviewed) Object.assign(service.roles, caseworkRoles)
  identity.sessionApps[0].products.push('casework')
  identity.sessionApps[0].roles.push('casework-staff')
  identity.users[0].roles.push('casework-staff')
  identity.sessionApps.push({
    id: 'casework-admin', clientSecretRef: 'secret:env/CASEWORK_ADMIN_CLIENT_SECRET', origin: app,
    redirectUris: [app + '/session/callback'], postLogoutRedirectUris: [app + '/session/signed-out'],
    products: ['casework'], tokenAttributes: ['registry_actor_kind'], roles: ['casework-administrator'],
  })
  identity.users.push({
    id: 'reference-review-admin', username: 'reference-review-admin',
    email: 'reference-review-admin@example.invalid', passwordRef: 'secret:env/ADMIN_REVIEW_PASSWORD',
    roles: ['casework-administrator'],
  })
  identity.clients = [{
    id: producer, publicJwksFile: 'casework/producer.jwks.json',
    roles: ['casework-requester'],
  }]
  const producerKey = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const metadata = { kid: 'reference-producer', alg: 'ES256', use: 'sig' }
  await write('casework/producer.jwks.json', JSON.stringify({
    keys: [{ ...producerKey.publicKey.export({ format: 'jwk' }), ...metadata }],
  }))
  await write('casework/producer.jwk.json', JSON.stringify({
    ...producerKey.privateKey.export({ format: 'jwk' }), ...metadata,
  }))

  session.modules.push({
    id: 'reviewer-tasks', product: 'casework', prefix: '/casework/', audience: reviewAudience,
    signIns: ['registrar', 'casework-admin'], upstream: { cluster: 'reviewer-tasks', prefixRewrite: '/' },
  })
  session.signIns.registrar.scopes.push('casework:staff')
  session.signIns['casework-admin'] = {
    clientId: 'casework-admin', clientSecretRef: 'secret:file/admin-client', scopes: ['casework:admin'],
  }
  session.pages.push({
    prefix: '/admin/', signIn: 'casework-admin', upstream: { cluster: 'admin-pages', prefixRewrite: '/' },
  })
  await write('session/secrets/admin-client', secretFiles.CASEWORK_ADMIN_CLIENT_SECRET)
}
if (profile !== 'casework' || reviewed) {
  // The identity receipt and bundle must name the same declaration digest.
  if (claim) await yaml('service.yaml', issuerService(declaration))
  else if (projected) await yaml('service.yaml', declaration)
  else await copyFile(servicePath, join(root, 'service.yaml'))
} else {
  await yaml('service.yaml', service)
}
await yaml('identity-deployment.yaml', identity)
await yaml('session.yaml', session)

const loopback = port_value => ({ socket_address: { address: '127.0.0.1', port_value } })
function addRelay(config, name, listen, target) {
  config.static_resources.listeners.push({
    name, address: listen,
    filter_chains: [{ filters: [{
      name: 'envoy.filters.network.tcp_proxy',
      typed_config: {
        '@type': 'type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy',
        stat_prefix: name, cluster: name,
      },
    }] }],
  })
  config.static_resources.clusters.push({
    name, type: 'STATIC', connect_timeout: '2s',
    load_assignment: { cluster_name: name, endpoints: [{ lb_endpoints: [{ endpoint: { address: target } }] }] },
  })
}
if (claim) {
  const edge = await read(new URL('edge.yaml', recipe))
  const pages = edge.static_resources.listeners.find(listener => listener.name === 'to_pages')
  for (const [name, port] of [['claim_pages', 8201], ['steward_pages', 8202]]) {
    const listener = structuredClone(pages)
    listener.name = name
    listener.address = loopback(port)
    listener.filter_chains[0].filters[0].typed_config.stat_prefix = name
    edge.static_resources.listeners.push(listener)
  }
  await yaml('claimant/edge.yaml', edge)
}

if (profile === 'coordinator') {
  const edge = await read(new URL('edge.yaml', recipe))
  const upstreams = await read(new URL('upstreams.yaml', recipe))
  const path = '/run/machine-edge/public.sock'
  addRelay(edge, 'machine_public_edge', { pipe: { path, mode: 0o600 } }, loopback(8080))
  addRelay(upstreams, 'to_machine_public_edge', loopback(8443), { pipe: { path } })
  await yaml('coordinator/edge.yaml', edge)
  await yaml('coordinator/upstreams.yaml', upstreams)
}

if (profile === 'casework') {
  const edge = await read(new URL('edge.yaml', recipe))
  const upstreams = await read(new URL('upstreams.yaml', recipe))
  const functionRelay = await read(new URL('function-relay.yaml', recipe))
  // Session reaches Casework in the products' namespace and the administrator
  // page the function host serves in its own namespace.
  for (const [name, front, target, config] of [
    ['reviewer-tasks', 8500, 8500, upstreams], ['admin-pages', 8501, 8200, functionRelay],
  ]) {
    const path = (config === upstreams ? '/run/products-relay/' : '/run/relay/') + name + '.sock'
    addRelay(edge, name, loopback(front), { pipe: { path } })
    addRelay(config, name, { pipe: { path, mode: 0o600 } }, loopback(target))
  }
  // The seeding client runs in the machine clients' namespace, apart from the
  // function host, and files review work at Casework's private address
  // through that namespace's own relay.
  const backendRelay = { static_resources: { listeners: [], clusters: [] } }
  const backendPath = '/run/products-relay/backend-casework.sock'
  addRelay(backendRelay, 'to_casework', loopback(8500), { pipe: { path: backendPath } })
  addRelay(upstreams, 'from_backend_casework', { pipe: { path: backendPath, mode: 0o600 } }, loopback(8500))
  await yaml('casework/edge.yaml', edge)
  await yaml('casework/upstreams.yaml', upstreams)
  await yaml('casework/function-relay.yaml', functionRelay)
  await yaml('casework/backend-relay.yaml', backendRelay)
}
