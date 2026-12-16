// Stage the browser profiles' inputs into a temporary directory and check what
// the runner relies on: the issuer's roles come from the preview's own
// service.yaml, and the Casework relays keep the function host's namespace
// apart from the products'. REFERENCE_YAML_MODULE names the yaml package
// entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  allowedFunctionHostRoutes, allowedGatewayRegistryRoutes, functionHostRoutes, gatewayRegistrySocket, relayRoutes,
  socketRoutes,
} from './function-host-routes.mjs'
import { staffTokensToFunctionHost } from './routes.mjs'
import { registrarOnly } from './claim-config.mjs'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const preview = fileURLToPath(new URL('../../../../products/platform/examples/service-previews/business-registration/',
  import.meta.url))
const cluster = join(recipe, '../../helm/registry-stack/tests/cluster')
const reviewedSource = fileURLToPath(new URL('../../../../products/breg/acceptance/reviewed-evidence-journey/',
  import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE

async function stage(t, profile, { chartReview = false, claim = false } = {}) {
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
  const project = chartReview || claim ? join(root, 'chart-preview', 'project') : previewProject
  if (chartReview || claim) {
    cpSync(preview, join(project, '..'), {
      recursive: true, filter: path => path !== join(preview, 'node_modules'),
    })
    const flags = claim ? ['--claim'] : []
    const prepared = spawnSync('node', [join(recipe, 'tests/claim-config.mjs'), yamlModule,
      join(project, '..'), ...flags], { encoding: 'utf8' })
    assert.equal(prepared.status, 0, prepared.stderr)
  }
  const staged = spawnSync('node', [join(recipe, 'tests/prepare-inputs.mjs'), profile, root, yamlModule,
    project, ...(claim ? ['', '--claim'] : [])], { encoding: 'utf8' })
  assert.equal(staged.status, 0)
  assert.ok(!staged.stdout && !staged.stderr, 'Input preparation must be silent.')
  if (chartReview) {
    const review = spawnSync('node', [join(cluster, 'prepare-review.mjs'), yamlModule, recipe, reviewedSource,
      project, root], { encoding: 'utf8' })
    assert.equal(review.status, 0, review.stderr)
  }
  const read = (path, decode = parse) => decode(readFileSync(join(root, path), 'utf8'))
  read.root = root
  return read
}

test('each reference run keeps a dedicated ES256 call-context key in Session secrets', {
  skip: !yamlModule,
}, async t => {
  const keys = []
  for (const [profile, options] of [
    ['breg'], ['breg', { claim: true }], ['coordinator'], ['casework'], ['casework', { chartReview: true }],
  ]) {
    const read = await stage(t, profile, options)
    const session = read('session.yaml')
    assert.ok(session.callContext?.signingKeyRef === 'secret:file/call-context.jwk')
    const path = 'session/secrets/call-context.jwk'
    assert.equal(statSync(join(read.root, path)).mode & 0o777, 0o600)
    const key = read(path, JSON.parse)
    assert.ok(key.kty === 'EC' && key.crv === 'P-256' && key.alg === 'ES256')
    assert.ok(typeof key.kid === 'string' && key.kid.trim())
    const signer = createPrivateKey({ key, format: 'jwk' })
    assert.ok(!keys.some(previous => signer.equals(previous)), 'Each run needs a fresh key.')
    keys.push(signer)
    const publicKey = createPublicKey(signer)
    for (const file of readdirSync(read.root, { recursive: true })) {
      if (file === path || !statSync(join(read.root, file)).isFile()) continue
      const bytes = readFileSync(join(read.root, file))
      assert.ok(!bytes.includes(key.d), 'Private key material escaped the Session secret.')
      if (file.endsWith('.jwks.json')) {
        for (const other of JSON.parse(bytes).keys) {
          assert.ok(!publicKey.equals(createPublicKey({ key: other, format: 'jwk' })))
        }
      }
    }
  }
})

test('the claim run gives BReg a verifier for the Session call-context key', { skip: !yamlModule }, async t => {
  const read = await stage(t, 'breg', { claim: true })
  const verifier = {
    trustDomain: read('session.yaml').publicOrigin,
    jwksSource: { type: 'static', documentRef: 'secret:file/call-context-jwks' },
  }
  for (const path of ['breg/admin/runtime.yaml', 'breg/identity-runtime.yaml', 'breg/rehearsal/runtime.yaml']) {
    assert.deepEqual(read(path).authentication.callContext, verifier, path)
  }
  const signing = read('session/secrets/call-context.jwk', JSON.parse)
  const signer = createPublicKey(createPrivateKey({ key: signing, format: 'jwk' }))
  for (const area of ['admin', 'rehearsal']) {
    const path = `breg/${area}/secrets/call-context-jwks`
    assert.equal(statSync(join(read.root, path)).mode & 0o777, 0o600, path)
    const { keys } = read(path, JSON.parse)
    assert.equal(keys.length, 1, path)
    const [key] = keys
    assert.ok(!('d' in key), 'The verifier copy holds only the public half.')
    assert.ok(key.kid === signing.kid && key.alg === 'ES256' && key.use === 'sig', path)
    assert.ok(createPublicKey({ key, format: 'jwk' }).equals(signer), path)
  }
  const plain = await stage(t, 'breg')
  assert.equal(plain('breg/admin/runtime.yaml').authentication.callContext, undefined)
  assert.equal(existsSync(join(plain.root, 'breg/admin/secrets/call-context-jwks')), false)
})

test('the issuer roles come from the preview service, never a recipe copy', { skip: !yamlModule }, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  assert.equal(existsSync(join(recipe, 'service.yaml')), false, 'The recipe keeps no copy of the service roles.')
  const service = parse(readFileSync(join(preview, 'service.yaml'), 'utf8'))
  registrarOnly(service)
  const { roles } = service
  const read = await stage(t, 'breg')
  assert.deepEqual(read('service.yaml').roles, roles)
  const casework = (await stage(t, 'casework'))('service.yaml').roles
  assert.deepEqual(casework.registrar, roles.registrar)
  assert.deepEqual(Object.keys(casework).filter(name => !(name in roles)).sort(),
    ['casework-administrator', 'casework-requester', 'casework-staff'])
})

test('the BReg and Coordinator variants stage only the registrar declaration', {
  skip: !yamlModule,
}, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const original = parse(readFileSync(join(preview, 'service.yaml'), 'utf8'))
  registrarOnly(original)
  for (const profile of ['breg', 'coordinator']) {
    const read = await stage(t, profile)
    assert.deepEqual(read('service.yaml'), original, profile)
  }
})

test('the chart checks the enriched declaration before rendering the Session gateway', {
  skip: !yamlModule,
}, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const read = await stage(t, 'casework', { chartReview: true })
  const serviceFile = 'chart-preview/service.yaml'
  const service = read(serviceFile)
  const digest = createHash('sha256').update(read(serviceFile, text => text)).digest('hex')
  assert.deepEqual(Object.keys(service.functions), ['register-business'])
  assert.doesNotMatch(read('chart-preview/web/src/page.ts', text => text), /claim-business/u)
  assert.doesNotMatch(read('chart-preview/web/public/index.html', text => text), /claimant-view/u)
  assert.throws(() => read('chart-preview/functions/claim-business/index.ts', text => text), { code: 'ENOENT' })
  assert.ok(service.roles.operator && service.roles['casework-staff'])
  assert.equal(read('session.yaml').functions.declarationDigest, 'sha256:' + digest)
  const registry = read('chart-preview/project/registry.yaml')
  assert.deepEqual(Object.keys(registry.actions).sort(), ['correct-status', 'register-business'])
  assert.deepEqual(Object.keys(registry.accessProfiles).sort(),
    ['business-registrar', 'operator', 'review-status', 'reviewer'])
  assert.equal(registry.recordTypes['business-claim-membership'], undefined)
  assert.equal(registry.recordTypes.business.mutationMode, 'create-only')
  assert.deepEqual(registry.recordTypes.business.fields.map(field => field.id),
    ['legal-name', 'registration-number', 'registering-office', 'status'])
  const dev = read('chart-preview/dev.yaml')
  assert.deepEqual(dev.people.operator.roles, ['operator'])
  assert.equal(dev.preview.actors['business-claimant'], undefined)
  assert.deepEqual(dev.preview.actors.operator.breg.post, ['/v1/actions/correct-status/proposals'])
  assert.deepEqual(dev.preview.actors.registrar.breg, (() => {
    const { preview: dev } = parse(readFileSync(join(preview, 'dev.yaml'), 'utf8'))
    return dev.actors?.registrar?.breg ?? dev.breg
  })())

  const runner = readFileSync(join(cluster, 'run-one-host.sh'), 'utf8')
  const projection = runner.indexOf('node "$recipe/tests/claim-config.mjs" "$yaml" "$preview"')
  const inputs = runner.indexOf('node "$recipe/tests/prepare-inputs.mjs" casework')
  const identity = runner.indexOf('identity generate thunderid --deployment "$preview/identity-deployment.yaml"')
  const check = runner.indexOf('service session-functions --service "$preview/service.yaml" --session "$REFERENCE_CONFIG/session.yaml"')
  const render = runner.indexOf('python3 -I "$repo/deploy/one_host_config.py"')
  assert.ok(projection >= 0 && inputs > projection && identity > inputs && check > identity && render > check)
  assert.ok(runner.slice(check, render).includes('--identity "$generated/identity-receipt.json" --check'))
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

test('the Coordinator proof uses the installed issuer resources', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const install = runner.indexOf('install -m 0600 "$generated/resources/resources.yaml"')
  const proof = runner.indexOf('node "$recipe/tests/stage-unlisted-coordinator.mjs"')
  const bootstrap = runner.indexOf('"${run[@]}" thunderid-setup\n')
  assert.ok(install >= 0 && proof > install && bootstrap > proof)
})

test('claim staging gives the comparison client only its own scoped Lookup', { skip: !yamlModule }, async t => {
  const read = await stage(t, 'breg', { claim: true })
  const { allowedClients, clientActorKinds, audience } = read('breg/identity-runtime.yaml').authentication.oidc.issuers.thunderid
  assert.deepEqual(allowedClients, [
    'business-registrar', 'business-claimant', 'register-business-functions-claim-service', 'business-claim-steward',
    'business-claim-proof-reader',
  ])
  assert.deepEqual(clientActorKinds, {
    'business-registrar': 'human',
    'business-claimant': 'human',
    'register-business-functions-claim-service': 'service',
    'business-claim-steward': 'human',
    'business-claim-proof-reader': 'service',
  })
  const service = read('service.yaml')
  assert.deepEqual(service.roles['claim-service'].accessProfiles, { breg: ['business-claim-service'] })
  assert.equal(service.roles.claimant, undefined)
  assert.deepEqual(service.roles['claim-proof-reader'], {
    actorKind: 'service', claims: ['registry_office'], accessProfiles: { breg: ['business-claim-proof-reader'] },
  })
  assert.deepEqual(read('identity-deployment.yaml').clients, [{
    id: 'business-claim-proof-reader', publicJwksFile: 'claim-authorization/proof-reader.jwks.json', roles: ['claim-proof-reader'],
    claims: { registry_office: 'central' },
  }])
  assert.deepEqual(read('identity-deployment.yaml').sessionExchangeClients, [{
    id: 'business-claimant',
    identityProvider: 'https://claimant.reference.test:9543',
    products: ['breg'],
    roles: [],
  }])
  const [publicKey] = read('claim-authorization/proof-reader.jwks.json', JSON.parse).keys
  assert.equal(publicKey.d, undefined)
  const { d, ...privateKeyPublicFields } = read('claim-authorization/proof-reader.jwk', JSON.parse)
  assert.ok(d)
  assert.deepEqual(privateKeyPublicFields, publicKey)
  const { parse } = await import(pathToFileURL(yamlModule))
  const registry = parse(readFileSync(join(preview, 'project/registry.yaml'), 'utf8'))
  const stagedRegistry = read('chart-preview/project/registry.yaml')
  const { 'business-claim-proof-reader': reader, ...originalProfiles } = stagedRegistry.accessProfiles
  assert.deepEqual(originalProfiles, registry.accessProfiles)
  assert.deepEqual(reader, {
    actorKind: 'service', requesterClients: ['business-claim-proof-reader'], principalClaim: 'sub',
    requiredScopes: ['registry:business:claim-proof-read'],
    permissions: { records: [{
      recordType: 'business', operations: ['lookup'],
      rowBoundaries: [{ field: 'registering-office', claim: 'registry_office', operator: 'equals' }],
      lookups: [{ selector: 'registration-number', valueOrigin: 'request' }],
    }] },
  })
  const claimProfile = registry.accessProfiles['business-claim-service']
  assert.deepEqual(claimProfile.requiredScopes, ['registry:business:claim'])
  assert.deepEqual(claimProfile.requesterClients, ['register-business-functions-claim-service'])
  assert.equal(claimProfile.actorKind, 'service')
  assert.deepEqual(Object.entries(stagedRegistry.accessProfiles)
    .filter(([, profile]) => Array.isArray(profile.requiredScopes) &&
      profile.requiredScopes.includes('registry:business:claim'))
    .map(([id]) => id), ['business-claim-service'])
  assert.deepEqual(Object.keys(claimProfile.permissions).sort(), ['actions', 'records'])
  assert.deepEqual(claimProfile.permissions.records.map(({ recordType, operations }) => [recordType, operations]),
    [['business', ['lookup']]])
  assert.deepEqual(claimProfile.permissions.actions.map(({ action, operations }) => [action, operations]),
    [['claim-business', ['invoke']]])
  const session = read('session.yaml')
  assert.equal(session.personAudience, audience)
  assert.deepEqual(Object.keys(session.functions.entries), ['register-business', 'claim-business'])
  assert.deepEqual(staffTokensToFunctionHost(session), [])
})
