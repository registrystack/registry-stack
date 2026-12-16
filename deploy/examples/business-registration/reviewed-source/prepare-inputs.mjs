// Stage the private inputs of the reviewed-source reference host under
// REFERENCE_CONFIG: random secrets, the BReg and Casework runtime files with
// their secret directories, machine client keys, the BReg schema-test
// credential, the identity deployment beside the service's own service.yaml,
// and the Session and relay configuration. It writes no value to stdout.
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { copyFile, mkdir, readFile, symlink, writeFile } from 'node:fs/promises'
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
const issuer = 'https://identity.reference.test:9443'

// People and the issuer.
const bootstrap = random()
const databasePassword = random()
const people = {
  STAFF_CLIENT_SECRET: random(),
  OPERATOR_CLIENT_SECRET: random(),
  REVIEW_ADMIN_CLIENT_SECRET: random(),
  REVIEWER_PASSWORD: random(),
  OPERATOR_PASSWORD: random(),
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
await write('session/secrets/staff-client', people.STAFF_CLIENT_SECRET)
await write('session/secrets/operator-client', people.OPERATOR_CLIENT_SECRET)
await write('session/secrets/review-admin-client', people.REVIEW_ADMIN_CLIENT_SECRET)
await write('session/secrets/audit-key', random())
await writeSessionStoreInputs(root, write)
await write('thunderid/bootstrap.yaml', await readFile(new URL('thunderid.yaml', base)))

// Machine clients: ThunderID holds each public key; the private key stays with
// the one process that signs the client's assertions.
const clientKeys = {}
for (const id of ['registry-producer', 'context-status']) {
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const metadata = { kid: id, alg: 'ES256', use: 'sig' }
  await write(`identity/clients/${id}.jwks.json`, JSON.stringify({ keys: [{ ...pair.publicKey.export({ format: 'jwk' }), ...metadata }] }))
  clientKeys[id] = JSON.stringify({ ...pair.privateKey.export({ format: 'jwk' }), ...metadata })
}

// Product runtime files. The admin copy carries the migration and
// administrator URLs; the runner stages only the serving secrets for runtime.
const databaseUrl = (user, password, database) => `postgresql://${user}:${password}@postgres:5432/${database}`
async function product(name, database, extraSecrets = {}) {
  const runtime = await read(new URL(name + '-runtime.yaml', here))
  const role = database.replaceAll('-', '_')
  const secrets = name + '/admin/secrets'
  await write(secrets + '/runtime-database-url', databaseUrl(role + '_runtime', random(), database))
  await write(secrets + '/migration-database-url', databaseUrl(role + '_migration', random(), database))
  await write(secrets + '/admin-database-url', databaseUrl('postgres', bootstrap, 'postgres'))
  await write(secrets + '/audit-key', random())
  await write(secrets + '/database-ca', await readFile(join(root, 'trust/postgres-ca.pem')))
  for (const [file, value] of Object.entries(extraSecrets)) await write(secrets + '/' + file, value)
  if (name === 'breg') runtime.database.roles = { runtime: role + '_runtime', migration: role + '_migration' }
  await yaml(name + '/admin/runtime.yaml', runtime)
  return runtime
}
const breg = await product('breg', 'source_registry', {
  'cursor-key': random(),
  'ask-hook-key': random(),
  'producer-client-id': 'registry-producer',
  'producer-jwk': clientKeys['registry-producer'],
})
await product('casework', 'source_casework', {
  'context-client-id': 'context-status',
  'context-client-key': clientKeys['context-status'],
})

// BReg's schema test runs before the issuer exists, against its own
// database, with a static key standing in for the issuer's. Each step's
// token carries the principal and purpose its journey names.
const rehearsal = structuredClone(breg)
rehearsal.identity.databaseId = 'source-registry-schema-test'
rehearsal.listener.bind = '127.0.0.1:0'
rehearsal.audit.path = '/run/rehearsal/audit.jsonl'
rehearsal.database.roles = { runtime: 'source_registry_schema_test_runtime', migration: 'source_registry_schema_test_migration' }
rehearsal.authentication.oidc.issuers.thunderid.jwksSource = { type: 'static', documentRef: 'secret:file/oidc-jwks' }
await yaml('breg/rehearsal/runtime.yaml', rehearsal)
const rehearsalSecrets = 'breg/rehearsal/secrets'
await write(rehearsalSecrets + '/runtime-database-url', databaseUrl('source_registry_schema_test_runtime', random(), 'source_registry_schema_test'))
await write(rehearsalSecrets + '/migration-database-url', databaseUrl('source_registry_schema_test_migration', random(), 'source_registry_schema_test'))
await write(rehearsalSecrets + '/admin-database-url', databaseUrl('postgres', bootstrap, 'postgres'))
for (const name of ['audit-key', 'cursor-key', 'ask-hook-key']) await write(rehearsalSecrets + '/' + name, random())
await write(rehearsalSecrets + '/producer-client-id', 'registry-producer')
await write(rehearsalSecrets + '/producer-jwk', clientKeys['registry-producer'])
await write(rehearsalSecrets + '/database-ca', await readFile(join(root, 'trust/postgres-ca.pem')))
const jwtPart = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
await write(rehearsalSecrets + '/oidc-jwks', JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid: 'schema-test' }] }))
const journeys = await read(join(service, 'registry/tests/journeys.yaml'))
const bindings = []
for (const journey of journeys.journeys) {
  for (const step of journey.steps) {
    const now = Math.floor(Date.now() / 1000)
    const claims = {
      iss: issuer, aud: breg.authentication.oidc.issuers.thunderid.audience, sub: step.claims.principal,
      iat: now, exp: now + 1800, jti: randomUUID(), client_id: 'registry-operator', azp: 'registry-operator',
      registry_principal: step.claims.principal, registry_purpose: step.claims.purpose,
      registry_actor_kind: step.actor === 'operator' ? 'human' : 'service', scope: step.claims.scopes.join(' '),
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
await symlink(join(service, 'service.yaml'), join(root, 'identity/service.yaml'))

// The desk runs in the function host's namespace with no product route.
// Casework's relay reaches the gateway's review socket from the products'
// namespace.
await copyFile(new URL('session.yaml', here), join(root, 'session.yaml'))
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
const cluster = (name, address) => ({
  name, type: 'STATIC', connect_timeout: '2s',
  load_assignment: { cluster_name: name, endpoints: [{ lb_endpoints: [{ endpoint: { address } }] }] },
})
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
  config.static_resources.clusters.push(cluster(name, target))
}
const relay = name => `${name === 'review-tasks' ? '/run/products-relay' : '/run/relay'}/${name}.sock`
addRelay(edge, 'review-tasks', loopback(8500), { pipe: { path: relay('review-tasks') } })
addRelay(edge, 'admin-pages', loopback(8501), { pipe: { path: relay('admin-pages') } })
// Each checked route has its own gateway cluster, so the operator's page and
// the administrator's Casework route have their own edge ports over the same
// sockets.
addRelay(edge, 'operator-pages', loopback(8502), { pipe: { path: relay('pages') } })
addRelay(edge, 'review-admin', loopback(8503), { pipe: { path: relay('review-tasks') } })
addRelay(functionRelay, 'admin-pages', { pipe: { path: relay('admin-pages'), mode: 0o600 } }, loopback(8501))
const caseworkRelay = { static_resources: { listeners: [], clusters: [] } }
const caseworkAddress = { pipe: { path: '/run/products-relay/casework.sock' } }
addRelay(caseworkRelay, 'casework-api', { pipe: { ...caseworkAddress.pipe, mode: 0o600 } }, loopback(8500))
addRelay(caseworkRelay, 'casework-to-registry', loopback(8100), { pipe: { path: '/run/products-relay/registry.sock' } })
addRelay(caseworkRelay, 'review-door', loopback(8601), { pipe: { path: '/run/registry/doors/review/review.sock' } })
addRelay(upstreams, 'to_casework', loopback(8500), caseworkAddress)
// The Casework relay logs only the presence of authorization headers.
upstreams.static_resources.listeners.push({
  name: 'review-tasks', address: { pipe: { path: relay('review-tasks'), mode: 0o600 } },
  filter_chains: [{ filters: [{
    name: 'envoy.filters.network.http_connection_manager',
    typed_config: {
      '@type': 'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager',
      stat_prefix: 'review_tasks',
      access_log: [{
        name: 'envoy.access_loggers.stdout',
        typed_config: {
          '@type': 'type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog',
          log_format: { json_format: {
            relay: 'review-tasks', method: '%REQ(:METHOD)%', path: '%REQ(:PATH)%',
            authorization: '%REQ(AUTHORIZATION):1%',
            sourceProfile: '%REQ(REGISTRY-SOURCE-PROFILE):1%',
            sourceAuthorization: '%REQ(REGISTRY-SOURCE-AUTHORIZATION):1%',
          } },
        },
      }],
      route_config: { virtual_hosts: [{
        name: 'casework', domains: ['*'],
        routes: [{ match: { prefix: '/' }, route: { cluster: 'review-tasks', timeout: '30s' } }],
      }] },
      http_filters: [{ name: 'envoy.filters.http.router', typed_config: { '@type': 'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router' } }],
    },
  }] }],
})
upstreams.static_resources.clusters.push(cluster('review-tasks', caseworkAddress))
await yaml('casework/edge.yaml', edge)
await yaml('casework/upstreams.yaml', upstreams)
await yaml('casework/function-relay.yaml', functionRelay)
await yaml('casework/isolated-review-relay.yaml', caseworkRelay)
