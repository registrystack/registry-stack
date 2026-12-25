// Write the credentials of BReg's schema test: a static key set that stands in
// for the issuer's, a token for each journey step that the key set verifies,
// and credentials.yaml, which names them. The private key is not kept, so new
// tokens come with a new key set. The tokens end after 30 minutes. Run it again
// for each later schema test: it replaces these files and no other. It takes
// the issuer and the audience from the schema test's runtime file. It prints
// nothing.
//
//   schema-test-credentials.mjs REHEARSAL_DIRECTORY YAML_MODULE BREG_PROJECT
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto'
import { realpathSync } from 'node:fs'
import { chmod, readFile, writeFile } from 'node:fs/promises'
import { isAbsolute, join } from 'node:path'
import { pathToFileURL } from 'node:url'

const jwtPart = value => Buffer.from(JSON.stringify(value)).toString('base64url')

export async function writeSchemaTestCredentials(directory, { parse, stringify }, project) {
  const read = async path => parse(await readFile(path, 'utf8'))
  const write = async (path, value) => {
    await writeFile(join(directory, path), value, { mode: 0o600 })
    await chmod(join(directory, path), 0o600)
  }
  const { issuer, audience } = (await read(join(directory, 'runtime.yaml'))).authentication.oidc.issuers.thunderid
  const { journeys } = await read(join(project, 'tests/journeys.yaml'))
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  await write('secrets/oidc-jwks', JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid: 'schema-test' }] }))
  const bindings = []
  for (const journey of journeys) {
    for (const step of journey.steps) {
      const now = Math.floor(Date.now() / 1000)
      const claims = {
        iss: issuer, aud: audience, sub: step.claims.principal,
        iat: now, exp: now + 1800, jti: randomUUID(), client_id: step.claims.requesterClient,
        azp: step.claims.requesterClient, registry_actor_kind: step.claims.actorKind, scope: step.claims.scopes.join(' '),
        ...step.claims.directClaims,
      }
      const unsigned = jwtPart({ alg: 'RS256', kid: 'schema-test', typ: 'at+jwt' }) + '.' + jwtPart(claims)
      const name = `token-${journey.id}-${step.id}`
      await write('secrets/' + name, unsigned + '.' + sign('sha256', Buffer.from(unsigned), privateKey).toString('base64url'))
      bindings.push({ journeyId: journey.id, stepId: step.id, credential: { type: 'bearer', tokenRef: 'secret:file/' + name } })
    }
  }
  await write('credentials.yaml', stringify({
    apiVersion: 'id.registrystack.org/formats/breg/schema-test-credentials/v1',
    kind: 'BRegSchemaTestCredentials',
    bindings,
  }, { aliasDuplicateObjects: false }))
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const paths = process.argv.slice(2)
  if (paths.length !== 3 || !paths.every(isAbsolute)) {
    console.error('Usage: schema-test-credentials.mjs REHEARSAL_DIRECTORY YAML_MODULE BREG_PROJECT (absolute paths)')
    process.exit(2)
  }
  const [directory, yaml, project] = paths
  await writeSchemaTestCredentials(directory, await import(pathToFileURL(yaml)), project)
}
