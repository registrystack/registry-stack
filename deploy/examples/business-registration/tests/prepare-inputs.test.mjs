// Stage the browser profiles' inputs into a temporary directory and check what
// the runner relies on: the issuer's roles come from the preview's own
// service.yaml, and the Casework relays keep the function host's namespace
// apart from the products'. REFERENCE_YAML_MODULE names the yaml package
// entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const preview = fileURLToPath(new URL('../../../../products/platform/examples/service-previews/business-registration/',
  import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE

async function stage(t, profile) {
  const { parse } = await import(pathToFileURL(yamlModule))
  const root = mkdtempSync(join(tmpdir(), `reference-${profile}-inputs-`))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const dir of ['app-tls', 'issuer-tls', 'postgres/schema', 'trust', 'browser-passwords', 'session/secrets',
    'session/audit', 'breg/audit', 'breg/runtime', 'casework/audit', 'casework/runtime', 'casework/project',
    'thunderid/bootstrap-secrets', 'thunderid/secrets', 'gateway', 'gateway-checked', 'relay']) {
    mkdirSync(join(root, dir), { recursive: true })
  }
  writeFileSync(join(root, 'trust/postgres-ca.pem'), 'synthetic CA\n')
  const staged = spawnSync('node', [join(recipe, 'tests/prepare-inputs.mjs'), profile, root, yamlModule,
    join(preview, 'project')], { encoding: 'utf8' })
  assert.equal(staged.status, 0, staged.stderr)
  return path => parse(readFileSync(join(root, path), 'utf8'))
}

test('the issuer roles come from the preview service, never a recipe copy', { skip: !yamlModule }, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  assert.equal(existsSync(join(recipe, 'service.yaml')), false, 'The recipe keeps no copy of the service roles.')
  const roles = parse(readFileSync(join(preview, 'service.yaml'), 'utf8')).roles
  const read = await stage(t, 'breg')
  assert.deepEqual(read('service.yaml').roles, roles)
  const casework = (await stage(t, 'casework'))('service.yaml').roles
  assert.deepEqual(casework.registrar, roles.registrar)
  assert.deepEqual(Object.keys(casework).filter(name => !(name in roles)).sort(),
    ['casework-administrator', 'casework-requester', 'casework-staff'])
})

test('the Casework profile relays pages and seeding through the function host', { skip: !yamlModule }, async t => {
  const read = await stage(t, 'casework')
  const names = file => read(file).static_resources.listeners.map(item => item.name).sort()
  assert.deepEqual(names('casework/function-relay.yaml'),
    ['admin-pages', 'from_coordinator', 'from_functions', 'from_pages', 'to_casework', 'to_registry'])
  assert.deepEqual(names('casework/upstreams.yaml'),
    ['from_function_casework', 'from_function_host', 'from_registry', 'reviewer-tasks', 'to_function_host'])
})
