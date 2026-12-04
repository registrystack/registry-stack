// The manual path and the runners share these operator steps, so the README's
// commands are the ones the automated proofs run. REFERENCE_YAML_MODULE names
// the yaml package entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE

function scratch(t) {
  const root = mkdtempSync(join(tmpdir(), 'reference-operator-steps-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

test('the ThunderID merge keeps the supplied blocks and adds the generated stores', { skip: !yamlModule }, async t => {
  const { parse, stringify } = await import(pathToFileURL(yamlModule))
  const root = scratch(t)
  writeFileSync(join(root, 'bootstrap.yaml'), stringify({
    server: { hostname: '0.0.0.0', port: 8090 }, jwt: { issuer: 'base' }, crypto: { keys: 'base' },
    database: { config: { host: 'postgres' } },
  }))
  writeFileSync(join(root, 'generated.yaml'), stringify({
    server: { public_url: 'https://identity.reference.test:9443' }, user: { store: 'generated' },
  }))
  const merged = spawnSync('node', [join(recipe, 'merge-thunderid-deployment.mjs'), yamlModule,
    join(root, 'bootstrap.yaml'), join(root, 'generated.yaml'), join(root, 'deployment.yaml')], { encoding: 'utf8' })
  assert.equal(merged.status, 0, merged.stderr)
  assert.equal(merged.stdout, '')
  assert.deepEqual(parse(readFileSync(join(root, 'deployment.yaml'), 'utf8')), {
    server: { hostname: '0.0.0.0', port: 8090, public_url: 'https://identity.reference.test:9443' },
    jwt: { issuer: 'base' }, crypto: { keys: 'base' }, database: { config: { host: 'postgres' } },
    user: { store: 'generated' },
  })
  assert.equal(statSync(join(root, 'deployment.yaml')).mode & 0o777, 0o600)
  const refused = spawnSync('node', [join(recipe, 'merge-thunderid-deployment.mjs'), yamlModule,
    join(root, 'bootstrap.yaml'), join(root, 'generated.yaml'), join(root, 'deployment.yaml')], { encoding: 'utf8' })
  assert.notEqual(refused.status, 0, 'The merge refuses to overwrite a deployment file.')
})

test('staging a serving copy takes the runtime, the package and only the serving secrets', t => {
  const root = scratch(t)
  const admin = join(root, 'breg/admin')
  mkdirSync(join(admin, 'package'), { recursive: true })
  mkdirSync(join(admin, 'secrets'))
  writeFileSync(join(admin, 'runtime.yaml'), 'runtime\n')
  writeFileSync(join(admin, 'package/manifest.json'), '{}\n')
  for (const name of ['runtime-database-url', 'database-ca', 'audit-key', 'cursor-key', 'admin-database-url',
    'migration-database-url']) {
    writeFileSync(join(admin, 'secrets', name), name, { mode: 0o600 })
  }
  const staged = spawnSync('bash', [join(recipe, 'stage-runtime.sh'), root, 'breg', 'cursor-key'], { encoding: 'utf8' })
  assert.equal(staged.status, 0, staged.stderr)
  const runtime = join(root, 'breg/runtime')
  assert.equal(readFileSync(join(runtime, 'package/manifest.json'), 'utf8'), '{}\n')
  assert.equal(statSync(join(runtime, 'runtime.yaml')).mode & 0o777, 0o600)
  for (const name of ['runtime-database-url', 'database-ca', 'audit-key', 'cursor-key']) {
    assert.equal(statSync(join(runtime, 'secrets', name)).mode & 0o777, 0o600, name)
  }
  for (const name of ['admin-database-url', 'migration-database-url']) {
    assert.equal(existsSync(join(runtime, 'secrets', name)), false, name)
  }
  const again = spawnSync('bash', [join(recipe, 'stage-runtime.sh'), root, 'breg'], { encoding: 'utf8' })
  assert.notEqual(again.status, 0, 'Staging refuses an existing serving copy.')
})
