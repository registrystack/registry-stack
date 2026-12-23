// Stage the private inputs of the reviewed-notice reference host under
// REFERENCE_CONFIG: random secrets, product runtime files with their secret
// directories, machine client keys, the BReg schema-test credential, the
// identity deployment beside the service's own service.yaml, and the Session
// and relay configuration. It writes no value to stdout.
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { chmod, copyFile, mkdir, readFile, symlink, writeFile } from 'node:fs/promises'
import { isAbsolute, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { writeSessionStoreInputs } from '../tests/session-store-inputs.mjs'

const [root, yamlPath, service] = process.argv.slice(2)
if (![root, yamlPath, service].every(path => path && isAbsolute(path)) || process.argv.length !== 5) {
  console.error('Usage: prepare-inputs.mjs REFERENCE_CONFIG YAML_MODULE SERVICE_DIRECTORY (absolute paths)')
  process.exit(2)
}
const { parse, stringify } = await import(pathToFileURL(yamlPath))
const here = new URL('./', import.meta.url)
const base = new URL('../', import.meta.url)
const read = async file => parse(await readFile(file, 'utf8'))
const write = async (path, value) => {
  await mkdir(join(root, path, '..'), { recursive: true })
  await writeFile(join(root, path), value, { mode: 0o600, flag: 'wx' })
}
const yaml = (path, value) => write(path, stringify(value, { aliasDuplicateObjects: false }))
const random = () => randomBytes(32).toString('hex')
// Coordinator reads its state, admission and audit keys as 32 raw bytes.
const rawKey = () => randomBytes(32)
const issuer = 'https://identity.reference.test:9443'

// People and the issuer.
const bootstrap = random()
const databasePassword = random()
const people = {
  REVIEW_DESK_CLIENT_SECRET: random(),
  REVIEW_ADMIN_CLIENT_SECRET: random(),
  REVIEWER_PASSWORD: random(),
  REVIEW_ADMIN_PASSWORD: random(),
}
await write('postgres/bootstrap-password', bootstrap)
await write('postgres/thunderid-password', databasePassword)
await write('thunderid/bootstrap-secrets/DB_CONFIG_PASSWORD', databasePassword)
await write('thunderid/bootstrap-secrets/ADMIN_PASSWORD', random())
await write('thunderid/secrets/DB_CONFIG_PASSWORD', databasePassword)
for (const [name, value] of Object.entries(people)) {
  await write('thunderid/secrets/' + name, value)
  if (name.endsWith('_PASSWORD')) await write('people/' + name, value)
}
await write('session/secrets/review-desk-client', people.REVIEW_DESK_CLIENT_SECRET)
await write('session/secrets/review-admin-client', people.REVIEW_ADMIN_CLIENT_SECRET)
await write('session/secrets/audit-key', random())
await writeSessionStoreInputs(root, write)
await copyFile(new URL('thunderid.yaml', base), join(root, 'thunderid/bootstrap.yaml'))
await chmod(join(root, 'thunderid/bootstrap.yaml'), 0o600)

// Machine clients: ThunderID holds each public key; the private key stays with
// the one process that signs the client's assertions.
const clientKeys = {}
for (const id of ['application-intake', 'coordinator-application-reader', 'coordinator-review-producer', 'coordinator-notices',
  'coordinator-operations']) {
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const metadata = { kid: id, alg: 'ES256', use: 'sig' }
  await write(`identity/clients/${id}.jwks.json`, JSON.stringify({ keys: [{ ...pair.publicKey.export({ format: 'jwk' }), ...metadata }] }))
  clientKeys[id] = JSON.stringify({ ...pair.privateKey.export({ format: 'jwk' }), ...metadata })
}
await write('intake/key.json', clientKeys['application-intake'])
await write('operations/key.json', clientKeys['coordinator-operations'])

// Product runtime files. The admin copy carries the migration and
// administrator URLs; the runner stages only the serving secrets for runtime.
const databaseUrl = (user, password, database) => `postgresql://${user}:${password}@postgres:5432/${database}`
const completionKey = random()
async function product(name, database, extraSecrets = {}, auditKey = random()) {
  const runtime = await read(new URL(name + '-runtime.yaml', here))
  const role = database.replaceAll('-', '_')
  const secrets = name + '/admin/secrets'
  // Coordinator requires the URL itself to name verified TLS.
  const tls = name === 'coordinator' ? '?sslmode=verify-full' : ''
  await write(secrets + '/runtime-database-url', databaseUrl(role + '_runtime', random(), database) + tls)
  await write(secrets + '/migration-database-url', databaseUrl(role + '_migration', random(), database) + tls)
  await write(secrets + '/admin-database-url', databaseUrl('postgres', bootstrap, 'postgres') + tls)
  await write(secrets + '/audit-key', auditKey)
  await write(secrets + '/database-ca', await readFile(join(root, 'trust/postgres-ca.pem')))
  for (const [file, value] of Object.entries(extraSecrets)) await write(secrets + '/' + file, value)
  if (name === 'breg') runtime.database.roles = { runtime: role + '_runtime', migration: role + '_migration' }
  if (name === 'coordinator') runtime.deployment.runtimeRole = role + '_runtime'
  await yaml(name + '/admin/runtime.yaml', runtime)
  return runtime
}
const breg = await product('breg', 'applications', { 'cursor-key': random() })
await product('casework', 'review_casework', { 'review-completion-key': completionKey })
await product('messaging', 'notice_messaging')
await product('coordinator', 'review_coordinator', {
  'review-completion-key': completionKey,
  'application-reader-jwk': clientKeys['coordinator-application-reader'],
  'review-producer-jwk': clientKeys['coordinator-review-producer'],
  'notices-jwk': clientKeys['coordinator-notices'],
  'state-key-1': rawKey(),
  'admission-key': rawKey(),
}, rawKey())

// BReg's schema test runs before the issuer exists, against its own
// database, with a static key standing in for the issuer's.
const rehearsal = structuredClone(breg)
rehearsal.identity.databaseId = 'applications-schema-test'
rehearsal.listener.bind = '127.0.0.1:0'
rehearsal.audit.path = '/run/rehearsal/audit.jsonl'
rehearsal.database.roles = { runtime: 'applications_schema_test_runtime', migration: 'applications_schema_test_migration' }
rehearsal.authentication.oidc.issuers.thunderid.jwksSource = { type: 'static', documentRef: 'secret:file/oidc-jwks' }
await yaml('breg/rehearsal/runtime.yaml', rehearsal)
const rehearsalSecrets = 'breg/rehearsal/secrets'
await write(rehearsalSecrets + '/runtime-database-url', databaseUrl('applications_schema_test_runtime', random(), 'applications_schema_test'))
await write(rehearsalSecrets + '/migration-database-url', databaseUrl('applications_schema_test_migration', random(), 'applications_schema_test'))
await write(rehearsalSecrets + '/admin-database-url', databaseUrl('postgres', bootstrap, 'postgres'))
await write(rehearsalSecrets + '/audit-key', random())
await write(rehearsalSecrets + '/cursor-key', random())
await write(rehearsalSecrets + '/database-ca', await readFile(join(root, 'trust/postgres-ca.pem')))
const jwtPart = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
await write(rehearsalSecrets + '/oidc-jwks', JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid: 'schema-test' }] }))
const journeys = await read(join(service, 'breg/tests/journeys.yaml'))
const bindings = []
for (const journey of journeys.journeys) {
  for (const step of journey.steps) {
    const now = Math.floor(Date.now() / 1000)
    const claims = {
      iss: issuer, aud: breg.authentication.oidc.issuers.thunderid.audience, sub: step.claims.principal,
      iat: now, exp: now + 1800, jti: randomUUID(), client_id: step.claims.requesterClient,
      azp: step.claims.requesterClient, registry_actor_kind: step.claims.actorKind, scope: step.claims.scopes.join(' '),
    }
    const unsigned = jwtPart({ alg: 'RS256', kid: 'schema-test', typ: 'at+jwt' }) + '.' + jwtPart(claims)
    const name = `token-${journey.id}-${step.id}`
    await write(rehearsalSecrets + '/' + name, unsigned + '.' + sign('sha256', Buffer.from(unsigned), privateKey).toString('base64url'))
    bindings.push({ journeyId: journey.id, stepId: step.id, credential: { type: 'bearer', tokenRef: 'secret:file/' + name } })
  }
}
await yaml('breg/rehearsal/credentials.yaml', {
  apiVersion: 'id.registrystack.org/formats/breg/schema-test-credentials/v1',
  kind: 'BRegSchemaTestCredentials',
  bindings,
})

// Identity generation reads service.yaml beside the deployment file, so the
// deployment sits next to a link to the service's own file, never a copy.
await copyFile(new URL('identity-deployment.yaml', here), join(root, 'identity/identity-deployment.yaml'))
await chmod(join(root, 'identity/identity-deployment.yaml'), 0o600)
await symlink(join(service, 'service.yaml'), join(root, 'identity/service.yaml'))

// Session and the relays carry exactly the BReg, desk page and Casework first
// hops. The desk runs in the function host's namespace with no product route. The intake backend runs in the machine clients' namespace, which
// reaches only BReg and Coordinator.
await copyFile(new URL('session.yaml', here), join(root, 'session.yaml'))
await chmod(join(root, 'session.yaml'), 0o600)
const edge = await read(new URL('edge.yaml', base))
const upstreams = await read(new URL('upstreams.yaml', base))
const functionRelay = await read(new URL('function-relay.yaml', base))
const keep = new Set([
  'app_tcp', 'issuer_https', 'to_registry', 'to_pages', 'app_tls', 'issuer_front', 'registry_socket', 'pages_socket',
  'from_registry', 'registry', 'from_pages', 'pages',
])
for (const config of [edge, upstreams, functionRelay]) {
  config.static_resources.listeners = config.static_resources.listeners.filter(item => keep.has(item.name))
  config.static_resources.clusters = config.static_resources.clusters.filter(item => keep.has(item.name))
}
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
for (const [name, port, config] of [['review-tasks', 8500, upstreams], ['admin-pages', 8501, functionRelay]]) {
  const relay = `${config === upstreams ? '/run/products-relay' : '/run/relay'}/${name}.sock`
  addRelay(edge, name, loopback(port), { pipe: { path: relay } })
  addRelay(config, name, { pipe: { path: relay, mode: 0o600 } }, loopback(port))
}
const backendRelay = { static_resources: { listeners: [], clusters: [] } }
for (const [name, port] of [['registry', 8100], ['coordinator', 8108]]) {
  const path = `/run/products-relay/backend-${name}.sock`
  addRelay(backendRelay, `to_${name}`, loopback(port), { pipe: { path } })
  addRelay(upstreams, `from_backend_${name}`, { pipe: { path, mode: 0o600 } }, loopback(port))
}
// BReg names its public path in every record's profile link, and the BReg
// client checks that link against its own base path. Coordinator reads BReg
// on the private namespace, so a loopback listener serves BReg under the same
// /registry/applications/ path the gateway publishes.
upstreams.static_resources.listeners.push({
  name: 'applications_private', address: loopback(8110),
  filter_chains: [{ filters: [{
    name: 'envoy.filters.network.http_connection_manager',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
      stat_prefix: 'applications_private',
      route_config: { virtual_hosts: [{
        name: 'applications', domains: ['*'],
        routes: [{ match: { prefix: '/registry/applications/' }, route: { cluster: 'applications_private', prefix_rewrite: '/' } }],
      }] },
      http_filters: [{ name: 'envoy.filters.http.router', typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router' } }],
    },
  }] }],
})
upstreams.static_resources.clusters.push({
  name: 'applications_private', type: 'STATIC', connect_timeout: '2s',
  load_assignment: { cluster_name: 'applications_private', endpoints: [{ lb_endpoints: [{ endpoint: { address: loopback(8100) } }] }] },
})
await yaml('casework/edge.yaml', edge)
await yaml('casework/upstreams.yaml', upstreams)
await yaml('casework/function-relay.yaml', functionRelay)
await yaml('casework/backend-relay.yaml', backendRelay)
