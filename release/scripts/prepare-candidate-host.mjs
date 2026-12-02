// SPDX-License-Identifier: Apache-2.0
// Disposable BReg inputs for the base reference recipe. Keep this in step
// with the reference host's fixture preparer when the two profiles land.
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { chmod, copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [recipePath, root, yamlPath, previewProject] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yamlPath))
const recipe = pathToFileURL(recipePath + '/')
const read = async file => parse(await readFile(file, 'utf8'))
const write = async (path, value) => writeFile(join(root, path), value, { mode: 0o600 })
const yaml = (path, value) => write(path, stringify(value, { aliasDuplicateObjects: false }))
const random = () => randomBytes(32).toString('hex')
const issuer = 'https://identity.reference.test:9443'

const bootstrap = random()
const databasePassword = random()
const admin = random()
const secretFiles = {
  DB_CONFIG_PASSWORD: databasePassword,
  REGISTRAR_CLIENT_SECRET: random(),
  REGISTRAR_PASSWORD: random(),
  SECOND_REGISTRAR_PASSWORD: random(),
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
async function runtimeFiles(area, database, runtime) {
  const relative = `breg/${area}`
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
  await write(secrets + '/cursor-key', random())
  runtime.database.roles = { runtime: role + '_runtime', migration: role + '_migration' }
  await yaml(relative + '/runtime.yaml', runtime)
  if (area === 'admin') {
    const host = structuredClone(runtime)
    host.package.root = join(root, relative, 'package')
    host.secretProviders.file.root = join(root, secrets)
    await yaml('breg/identity-runtime.yaml', host)
  }
}

const breg = await read(new URL('breg-runtime.yaml', recipe))
await runtimeFiles('admin', 'business', breg)
const rehearsal = structuredClone(breg)
rehearsal.identity.databaseId = 'business-schema-test'
rehearsal.listener.bind = '127.0.0.1:0'
rehearsal.audit.path = '/run/rehearsal/audit.jsonl'
rehearsal.authentication.oidc.issuers.thunderid.jwksSource = { type: 'static', documentRef: 'secret:file/oidc-jwks' }
await runtimeFiles('rehearsal', 'business_schema_test', rehearsal)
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

await copyFile(new URL('service.yaml', recipe), join(root, 'service.yaml'))
await copyFile(new URL('identity-deployment.yaml', recipe), join(root, 'identity-deployment.yaml'))
