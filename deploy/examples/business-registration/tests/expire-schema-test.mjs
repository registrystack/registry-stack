// Give the BReg schema-test inputs of an instance the state they have two
// hours after the installation: each token keeps its claims, and its life has
// ended. The installation keeps no signing key, so this signs with its own and
// replaces the key set too.
//
//   expire-schema-test.mjs REHEARSAL_DIRECTORY
import { generateKeyPairSync, sign } from 'node:crypto'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const secrets = join(process.argv[2], 'secrets')
const tokens = readdirSync(secrets).filter(name => name.startsWith('token-'))
if (tokens.length === 0) throw new Error('The schema-test inputs hold no token.')
const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const keySet = JSON.parse(readFileSync(join(secrets, 'oidc-jwks'), 'utf8'))
Object.assign(keySet.keys[0], publicKey.export({ format: 'jwk' }))
writeFileSync(join(secrets, 'oidc-jwks'), JSON.stringify(keySet))
for (const name of tokens) {
  const [header, payload] = readFileSync(join(secrets, name), 'utf8').split('.')
  const claims = JSON.parse(Buffer.from(payload, 'base64url'))
  const unsigned = header + '.' + part({ ...claims, iat: claims.iat - 7200, exp: claims.exp - 7200 })
  writeFileSync(join(secrets, name), unsigned + '.' + sign('sha256', Buffer.from(unsigned), privateKey).toString('base64url'))
}
