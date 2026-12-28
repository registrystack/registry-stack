// Stands in for the containers of the upgrade's build step. For the schema
// test it checks what bregctl checks first: the test database is new, and each
// journey step of the project has a token that the key set verifies and whose
// life has not ended, and the runtime file says where TLS ends. The file STUB_TEST_DATABASE stands for the database and
// says `new` or `used`.
//
//   upgrade-build-stub.mjs YAML_MODULE compose exec ... --command SQL
//   upgrade-build-stub.mjs YAML_MODULE run [--volume SOURCE:TARGET[:ro]]... breg-admin ARGS...
//   upgrade-build-stub.mjs YAML_MODULE tool PROGRAM ARGS...
import { createPublicKey, verify } from 'node:crypto'
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [yaml, kind, ...args] = process.argv.slice(2)
const { parse } = await import(pathToFileURL(yaml))
const digest = 'sha256:' + '0'.repeat(64)
if (kind === 'tool') {
  if (args[0].endsWith('/caseworkctl') && args[1] === 'check') {
    console.log(JSON.stringify({ policyBindings: [{ id: 'application-review', version: '1', digest }] }))
  }
  process.exit(0)
}
const database = process.env.STUB_TEST_DATABASE
if (kind === 'compose') {
  if (!/^DROP DATABASE (IF EXISTS )?(applications|business)_schema_test$/u.test(args.at(-1))) throw new Error('An unexpected statement.')
  rmSync(database)
  process.exit(0)
}
const mounts = {}
while (args[0] === '--volume') {
  const [source, target] = args.splice(0, 2)[1].split(':')
  mounts[target] = source
}
const command = args[1]
if (['provision', 'test'].includes(command)) {
  // bregctl refuses a runtime file that does not say where TLS ends.
  const runtime = parse(readFileSync(mounts['/run/breg/runtime.yaml'] ?? join(mounts['/run/breg'], 'runtime.yaml'), 'utf8'))
  if (!runtime.listener.tlsTermination) throw new Error('The required member `tlsTermination` is missing.')
}
if (command === 'provision') {
  // An existing database stays as it is.
  try {
    writeFileSync(database, 'new', { flag: 'wx' })
  } catch (error) {
    if (error.code !== 'EEXIST') throw error
  }
}
if (command === 'test') {
  if (readFileSync(database, 'utf8') !== 'new') throw new Error('The schema-test database is not clean.')
  writeFileSync(database, 'used')
  const inputs = mounts['/run/breg']
  const journeys = parse(readFileSync(join(mounts['/run/project'], 'tests/journeys.yaml'), 'utf8')).journeys
  const { bindings } = parse(readFileSync(join(inputs, 'credentials.yaml'), 'utf8'))
  const { keys: [key] } = JSON.parse(readFileSync(join(inputs, 'secrets/oidc-jwks'), 'utf8'))
  for (const journey of journeys) {
    for (const step of journey.steps) {
      const binding = bindings.find(item => item.journeyId === journey.id && item.stepId === step.id)
      if (!binding) throw new Error(`The step ${step.id} has no token.`)
      const token = readFileSync(join(inputs, 'secrets', binding.credential.tokenRef.replace('secret:file/', '')), 'utf8')
      const [header, payload, signature] = token.split('.')
      const signed = verify('sha256', Buffer.from(header + '.' + payload), createPublicKey({ key, format: 'jwk' }),
        Buffer.from(signature, 'base64url'))
      const claims = JSON.parse(Buffer.from(payload, 'base64url'))
      if (!signed || claims.sub !== step.claims.principal) throw new Error(`The token of ${step.id} is not valid.`)
      for (const [name, value] of Object.entries(step.claims.directClaims ?? {})) {
        if (claims[name] !== value) throw new Error(`The token of ${step.id} has no claim ${name}.`)
      }
      if (claims.exp * 1000 <= Date.now()) throw new Error(`The token of ${step.id} has expired.`)
    }
  }
  writeFileSync(join(mounts['/run/rehearsal'], 'receipt.json'), '{}')
}
if (command === 'package') {
  mkdirSync(join(mounts['/run/rehearsal'], 'build/package'), { recursive: true })
  console.log(JSON.stringify({ packageDigest: digest }))
}
