import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { chmod, copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { functionRouteDifferences } from './routes.mjs'

const [profile, root, yamlPath, previewProject, bundle] = process.argv.slice(2)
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
await copyFile(new URL('thunderid.yaml', recipe), join(root, 'thunderid/bootstrap.yaml'))

const databaseUrl = (user, password, database) => `postgresql://${user}:${password}@postgres:5432/${database}`
async function runtimeFiles(product, area, database, runtime, localFiles = true) {
  const relative = `${product}/${area}`
  const secrets = relative + '/secrets'
  const role = database.replaceAll('-', '_')
  await mkdir(join(root, secrets), { recursive: true })
  await write(secrets + '/runtime-database-url', databaseUrl(role + '_runtime', random(), database))
  await write(secrets + '/migration-database-url', databaseUrl(role + '_migration', random(), database))
  await write(secrets + '/admin-database-url', databaseUrl('postgres', bootstrap, 'postgres'))
  await write(secrets + '/audit-key', random())
  const ca = join(root, secrets, 'database-ca')
  await copyFile(join(root, 'trust/postgres-ca.pem'), ca)
  await chmod(ca, 0o600)
  if (product === 'breg') {
    await write(secrets + '/cursor-key', random())
    runtime.database.roles = { runtime: role + '_runtime', migration: role + '_migration' }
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
const declaration = await read(join(previewProject, '..', 'service.yaml'))
const { apiVersion, kind, roles } = declaration
const service = profile === 'coordinator' ? structuredClone(declaration) : { apiVersion, kind, roles }
if (profile === 'coordinator') {
  // The preview export exercises a local role. The deployed run uses its separate fixture issuer.
  delete service.roles['coordinator-preview']
  // ThunderID reads the caller and service-identity bindings. Session uses asCaller.
  service.functions = Object.fromEntries(Object.entries(service.functions).map(([id, { callers, asService }]) =>
    [id, { callers, asService }]))
}
const session = await read(new URL('session.yaml', recipe))
if (profile === 'coordinator') {
  const config = await read(new URL('coordinator/session-functions.yaml', recipe))
  const manifest = bundle ? await read(join(bundle, 'manifest.json')) : undefined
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
const routeDifferences = functionRouteDifferences(session, declaration)
if (routeDifferences.length) {
  throw new Error('session.yaml must forward exactly the declared browser functions: ' + routeDifferences.join('; '))
}
if (profile === 'casework') {
  const runtime = await read(new URL('casework/runtime.yaml', recipe))
  await runtimeFiles('casework', 'admin', 'reference_casework', runtime)
  const managed = await read(new URL('../../../products/casework/examples/standalone-decision/casework.yaml', recipe))
  Object.assign(managed.trustedProducers.requester, { issuer, subject: producer })
  await yaml('casework/project/casework.yaml', managed)

  for (const [accessProfile, actorKind] of [['staff', 'human'], ['administrator', 'human'], ['requester', 'service']]) {
    service.roles['casework-' + accessProfile] = { actorKind, accessProfiles: { casework: [accessProfile] } }
  }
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
await yaml('service.yaml', service)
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
