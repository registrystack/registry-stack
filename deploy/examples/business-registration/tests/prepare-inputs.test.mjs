// Stage the browser profiles' inputs into a temporary directory and check what
// the runner relies on: the issuer's roles come from the preview's own
// service.yaml, and the Casework relays keep the function host's namespace
// apart from the products'. REFERENCE_YAML_MODULE names the yaml package
// entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  allowedFunctionHostRoutes, allowedGatewayRegistryRoutes, functionHostRoutes, gatewayRegistrySocket, relayRoutes,
  socketRoutes,
} from './function-host-routes.mjs'
import { staffTokensToFunctionHost } from './routes.mjs'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const preview = fileURLToPath(new URL('../../../../products/platform/examples/service-previews/business-registration/',
  import.meta.url))
const cluster = join(recipe, '../../helm/registry-stack/tests/cluster')
const reviewedSource = fileURLToPath(new URL('../../../../products/breg/acceptance/reviewed-evidence-journey/',
  import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE

async function stage(t, profile, { chartReview = false } = {}) {
  const { parse } = await import(pathToFileURL(yamlModule))
  const root = mkdtempSync(join(tmpdir(), `reference-${profile}-inputs-`))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const dir of ['app-tls', 'issuer-tls', 'postgres/schema', 'trust', 'browser-passwords', 'session/secrets',
    'session/audit', 'breg/audit', 'breg/runtime', 'casework/audit', 'casework/runtime', 'casework/project',
    'thunderid/bootstrap-secrets', 'thunderid/secrets', 'gateway', 'gateway-checked', 'relay']) {
    mkdirSync(join(root, dir), { recursive: true })
  }
  writeFileSync(join(root, 'trust/postgres-ca.pem'), 'synthetic CA\n')
  const previewProject = join(preview, 'project')
  const project = chartReview ? join(root, 'chart-preview', 'project') : previewProject
  if (chartReview) {
    cpSync(previewProject, project, { recursive: true })
    cpSync(join(preview, 'service.yaml'), join(project, '..', 'service.yaml'))
  }
  const staged = spawnSync('node', [join(recipe, 'tests/prepare-inputs.mjs'), profile, root, yamlModule,
    project], { encoding: 'utf8' })
  assert.equal(staged.status, 0, staged.stderr)
  if (chartReview) {
    const review = spawnSync('node', [join(cluster, 'prepare-review.mjs'), yamlModule, recipe, reviewedSource,
      project, root], { encoding: 'utf8' })
    assert.equal(review.status, 0, review.stderr)
  }
  return (path, decode = parse) => decode(readFileSync(join(root, path), 'utf8'))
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

test('the BReg and Coordinator receipts hash the exact service declaration exported with the bundle', {
  skip: !yamlModule,
}, async t => {
  for (const profile of ['breg', 'coordinator']) {
    const read = await stage(t, profile)
    assert.equal(read('service.yaml', text => text), readFileSync(join(preview, 'service.yaml'), 'utf8'), profile)
  }
})

test('the Casework profile relays pages through the function host and seeding apart from it', {
  skip: !yamlModule,
}, async t => {
  const read = await stage(t, 'casework')
  const names = file => read(file).static_resources.listeners.map(item => item.name).sort()
  assert.deepEqual(names('casework/function-relay.yaml'),
    ['admin-pages', 'from_pages', 'to_functions_door'])
  // Casework adds no route out of the function host.
  assert.deepEqual(functionHostRoutes(read('casework/function-relay.yaml').static_resources),
    allowedFunctionHostRoutes)
  assert.deepEqual(names('casework/upstreams.yaml'), ['from_backend_casework',
    'from_registry', 'reviewer-tasks'])
  // The seeding client's relay listens only on its own loopback and reaches
  // Casework through its own owner-only socket, never the function host's.
  const backend = read('casework/backend-relay.yaml').static_resources
  assert.deepEqual(backend.listeners.map(item => [item.name, item.address]),
    [['to_casework', { socket_address: { address: '127.0.0.1', port_value: 8500 } }]])
  assert.deepEqual(relayRoutes(backend),
    [['to_casework', '127.0.0.1:8500', 'pipe:/run/products-relay/backend-casework.sock']])
  const upstreams = read('casework/upstreams.yaml').static_resources
  const from = upstreams.listeners.find(item => item.name === 'from_backend_casework')
  assert.deepEqual(from.address, { pipe: { path: '/run/products-relay/backend-casework.sock', mode: 0o600 } })
  // On the products' side, the seeding client's socket reaches only Casework
  // and the function host's reaches only BReg.
  assert.deepEqual(socketRoutes(upstreams, '/run/products-relay/backend-casework.sock'),
    [['pipe:/run/products-relay/backend-casework.sock', '127.0.0.1:8500']])
  assert.deepEqual(socketRoutes(upstreams, gatewayRegistrySocket), allowedGatewayRegistryRoutes)
})

// The security condition for function code that holds the caller's token: no profile this
// recipe ships sends the function host a product token under a sign-in that reaches staff work.
test('no profile sends the function host a staff or reviewer product token', { skip: !yamlModule }, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const shipped = path => parse(readFileSync(join(recipe, path), 'utf8'))
  const profiles = {
    breg: (await stage(t, 'breg'))('session.yaml'),
    casework: (await stage(t, 'casework'))('session.yaml'),
    coordinator: (await stage(t, 'coordinator'))('session.yaml'),
    chart: (await stage(t, 'casework', { chartReview: true }))('session.yaml'),
    'reviewed-notice': shipped('reviewed-notice/session.yaml'),
    'reviewed-source': shipped('reviewed-source/session.yaml'),
  }
  // BReg uses the shipped file. Casework, Coordinator and the chart use staged files.
  assert.deepEqual(profiles.breg, shipped('session.yaml'))
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  assert.ok(runner.includes([
    'session_file="$recipe/session.yaml"',
    'if [[ "$profile" == casework || "$profile" == coordinator ]]; then',
    '  session_file="$REFERENCE_CONFIG/session.yaml"',
    'fi',
  ].join('\n')))
  const chart = readFileSync(join(cluster, 'run-one-host.sh'), 'utf8')
  const chartStage = chart.indexOf('node "$recipe/tests/prepare-inputs.mjs" casework "$REFERENCE_CONFIG"')
  const chartReview = chart.indexOf('node "$here/prepare-review.mjs"')
  const chartSource = chart.indexOf('--source "$REFERENCE_CONFIG/session.yaml"')
  assert.ok(chartStage >= 0 && chartReview > chartStage && chartSource > chartReview)
  // Every profile's findings at once, so one failing profile hides no other.
  const findings = Object.entries(profiles).map(([profile, session]) => [profile, staffTokensToFunctionHost(session)])
  assert.deepEqual(Object.fromEntries(findings), Object.fromEntries(findings.map(([profile]) => [profile, []])))
})
