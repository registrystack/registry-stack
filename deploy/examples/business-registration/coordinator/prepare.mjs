import { generateKeyPairSync, randomBytes } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { isAbsolute, join } from 'node:path'

const [root, digest, ...extra] = process.argv.slice(2)
const digestSlot = 'sha256:' + '0'.repeat(64)
if (!root || !isAbsolute(root) || !/^sha256:[a-f0-9]{64}$/u.test(digest) || digest === digestSlot || extra.length) {
  throw new Error('Pass the absolute reference config directory and the sealed Coordinator package digest.')
}

const template = await readFile(new URL('runtime.yaml', import.meta.url), 'utf8')
if (template.split(digestSlot).length !== 2) throw new Error('Expected one Coordinator package digest slot.')
const runtime = template.replace(digestSlot, digest)
const adminUrl = await readFile(join(root, 'breg/admin/secrets/admin-database-url'))
const databaseCa = await readFile(join(root, 'trust/postgres-ca.pem'))
const databaseUrl = role => `postgresql://reference_coordinator_${role}:${randomBytes(32).toString('hex')}@postgres:5432/reference_coordinator?sslmode=verify-full`
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const jwk = { ...publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid: 'reference-coordinator' }
const serving = {
  'runtime-database-url': databaseUrl('runtime'),
  'database-ca': databaseCa,
  'audit-key': randomBytes(32),
  'admission-key': randomBytes(32),
  'state-key': randomBytes(32),
  'oidc-jwks': JSON.stringify({ keys: [jwk] }),
}

const path = (...parts) => join(root, 'coordinator', ...parts)
const write = (value, ...parts) => writeFile(path(...parts), value, { flag: 'wx', mode: 0o600 })
for (const [area, secrets] of Object.entries({
  admin: { ...serving, 'admin-database-url': adminUrl, 'migration-database-url': databaseUrl('migration') },
  runtime: serving,
})) {
  await mkdir(path(area, 'secrets'), { recursive: true, mode: 0o700 })
  await write(runtime, area, 'runtime.yaml')
  for (const [name, value] of Object.entries(secrets)) await write(value, area, 'secrets', name)
}
// One function host key: the host reads it from its own mount, and only the serving
// Coordinator holds it, for a service function connection's hostKeyRef.
const functionHostKey = randomBytes(32).toString('base64url')
await mkdir(path('function-host'), { mode: 0o700 })
await write(functionHostKey, 'function-host', 'key')
await write(functionHostKey, 'runtime', 'secrets', 'function-host-key')
for (const area of ['audit', 'proof']) await mkdir(path(area), { mode: 0o700 })
await write(privateKey.export({ type: 'pkcs8', format: 'pem' }), 'proof', 'signing-key.pem')
