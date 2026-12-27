// Stage the reviewed-notice inputs into a temporary directory and check the
// boundaries the runner relies on. REFERENCE_YAML_MODULE names the yaml
// package entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import childProcess, { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  allowedGatewayRegistryRoutes, functionHostRoutes, gatewayRegistrySocket, relayRoutes,
  socketRoutes,
} from './function-host-routes.mjs'
import { sessionStoreBlockFindings, sessionStoreFindings } from './session-store-inputs.mjs'
import { retainedReview } from './reviewed-notice-rollback.mjs'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const service = fileURLToPath(new URL('../../../../products/coordinator/examples/reviewed-notice-service', import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE

test('rollback checks both log streams for every drained product before replacing it', async t => {
  const config = mkdtempSync(join(tmpdir(), 'reviewed-notice-rollback-'))
  t.after(() => rmSync(config, { recursive: true, force: true }))
  mkdirSync(join(config, 'trust'))
  writeFileSync(join(config, 'trust/https-ca.pem'), 'synthetic CA')
  const image = 'sha256:' + 'a'.repeat(64)
  const original = process.env.REFERENCE_SERVICE_RUNTIME_IMAGE
  process.env.REFERENCE_SERVICE_RUNTIME_IMAGE = image
  t.after(() => {
    if (original === undefined) delete process.env.REFERENCE_SERVICE_RUNTIME_IMAGE
    else process.env.REFERENCE_SERVICE_RUNTIME_IMAGE = original
  })
  const products = ['breg', 'casework', 'coordinator', 'messaging']
  const ids = products.map((_, index) => String(index + 1).repeat(12))
  const composeArgs = ['compose', '--file', join(recipe, 'reviewed-notice/compose.service-runtime.yaml')]
  const events = []
  let logs
  const mock = t.mock.method(childProcess, 'spawnSync', (_, args) => {
    if (args[0] === 'inspect') {
      if (args[2].includes('ExitCode')) events.push('drained ' + args[3])
      return { status: 0, stdout: args[2] === '{{.Image}}' ? image : 'exited 0' }
    }
    if (args[0] === 'logs') {
      events.push('logs ' + args[1])
      return logs
    }
    throw new Error('Unexpected Docker command.')
  })
  syncBuiltinESMExports()
  t.after(() => {
    mock.mock.restore()
    syncBuiltinESMExports()
  })
  const compose = (command, ...args) => {
    if (command === 'ps') return ids[products.indexOf(args.at(-1))] ?? 'e'.repeat(12)
    if (command === 'up') {
      events.push('replace')
      throw new Error('Reached replacement.')
    }
    assert.equal(command, 'stop')
  }
  const replace = retainedReview({ config, composeArgs, compose })
  const clean = { status: 0, stdout: 'started', stderr: 'drained' }
  const marker = 'Bearer synthetic-disposable-marker'
  for (const failure of [{ stdout: marker }, { stderr: marker }, { status: 1 }, { error: new Error(marker) }]) {
    logs = { ...clean, ...failure }
    for (const target of ['native', 'common']) {
      await assert.rejects(replace(target), error => /log/i.test(error.message) && !error.message.includes(marker))
    }
    assert.ok(!events.includes('replace'))
  }
  events.length = 0
  logs = clean
  await assert.rejects(replace('common'), /Reached replacement/)
  assert.deepEqual(events, [...ids.flatMap(id => ['drained ' + id, 'logs ' + id]), 'replace'])
})

test('the compact rollback drains the one container and never runs both layouts', async t => {
  const config = mkdtempSync(join(tmpdir(), 'reviewed-notice-rollback-'))
  t.after(() => rmSync(config, { recursive: true, force: true }))
  mkdirSync(join(config, 'trust'))
  writeFileSync(join(config, 'trust/https-ca.pem'), 'synthetic CA')
  const image = 'sha256:' + 'a'.repeat(64)
  assert.equal(process.env.REFERENCE_COMPACT_IMAGE, undefined)
  process.env.REFERENCE_COMPACT_IMAGE = image
  t.after(() => { delete process.env.REFERENCE_COMPACT_IMAGE })
  const overlay = ['--file', join(recipe, 'reviewed-notice/compose.compact.yaml')]
  const events = []
  // One stand-in Docker: it knows which layout each Compose call names.
  const run = args => {
    const compact = args.includes(overlay[1])
    const command = args.find(arg => ['ps', 'stop', 'up', 'start'].includes(arg))
    const names = args.slice(args.indexOf(command) + 1).filter(arg => /^[a-z]/.test(arg))
    if (command === 'ps') {
      const known = compact ? 'compact' : 'breg casework coordinator messaging'
      assert.ok(known.includes(names.at(-1)) || ['postgres', 'session', 'upstreams', 'mail-relay'].includes(names.at(-1)))
      return Buffer.from(names.at(-1)).toString('hex').padEnd(12, '0').slice(0, 12)
    }
    events.push([compact ? 'compact' : 'native', command, ...names, ...args.filter(arg => arg === '--remove-orphans')].join(' '))
    if (command === 'up') throw new Error('Reached replacement.')
    return ''
  }
  const mock = t.mock.method(childProcess, 'spawnSync', (_, args) => {
    if (args[0] === 'compose') return { status: 0, stdout: run(args) }
    if (args[0] === 'inspect') return { status: 0, stdout: args[2] === '{{.Image}}' ? image : 'exited 0' }
    assert.equal(args[0], 'logs')
    return { status: 0, stdout: 'started', stderr: 'drained' }
  })
  syncBuiltinESMExports()
  t.after(() => {
    mock.mock.restore()
    syncBuiltinESMExports()
  })
  const composeArgs = ['compose', ...overlay]
  const replace = retainedReview({ config, composeArgs, compose: (...args) => run([...composeArgs, ...args]) })
  await assert.rejects(replace('native'), /Reached replacement/)
  assert.deepEqual(events.splice(0), ['compact stop gateway', 'compact stop compact',
    'native up never breg casework coordinator messaging --remove-orphans'])
  await assert.rejects(replace('common'), /Reached replacement/)
  assert.deepEqual(events, ['native stop gateway', 'native stop coordinator', 'native stop breg casework messaging',
    'compact up never compact --remove-orphans'])
})

test('the mailbox probe waits for delivery after Messaging accepts a notice', () => {
  const probe = readFileSync(new URL('./reviewed-notice-mailbox.mjs', import.meta.url), 'utf8')
  const run = spawnSync(process.execPath, ['--input-type=module', '-e', `
    let reads = 0
    globalThis.fetch = async () => Response.json({ messages: ++reads === 1 ? [] : [{
      To: [{ Address: 'amina@example.invalid' }], Subject: 'Application approved',
    }] })
    ${probe}
  `], { encoding: 'utf8', timeout: 60_000 })
  assert.equal(run.status, 0, run.stderr)
  assert.deepEqual(JSON.parse(run.stdout), [{ to: ['amina@example.invalid'], subject: 'Application approved' }])
})

test('reviewed-notice inputs keep secrets private and relays exact', { skip: !yamlModule }, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const root = mkdtempSync(join(tmpdir(), 'reviewed-notice-inputs-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'trust'))
  writeFileSync(join(root, 'trust/postgres-ca.pem'), 'synthetic CA\n')

  const staged = spawnSync('node', [join(recipe, 'reviewed-notice/prepare-inputs.mjs'), root, yamlModule, service],
    { encoding: 'utf8' })
  assert.equal(staged.status, 0, staged.stderr)
  assert.equal(staged.stdout, '', 'Staging prints nothing.')
  const read = path => readFileSync(join(root, path), 'utf8')

  for (const path of ['intake/key.json', 'coordinator/admin/secrets/admission-key', 'session/secrets/audit-key',
    'thunderid/secrets/REVIEWER_PASSWORD', 'breg/admin/secrets/runtime-database-url', 'session.yaml',
    'identity/identity-deployment.yaml']) {
    assert.equal(statSync(join(root, path)).mode & 0o777, 0o600, path)
  }
  for (const key of ['state-key-1', 'admission-key', 'audit-key']) {
    assert.equal(readFileSync(join(root, 'coordinator/admin/secrets', key)).length, 32, key)
  }
  for (const name of ['runtime', 'migration', 'admin']) {
    assert.match(read(`coordinator/admin/secrets/${name}-database-url`), /\?sslmode=verify-full$/)
  }
  assert.equal(read('casework/admin/secrets/review-completion-key'),
    read('coordinator/admin/secrets/review-completion-key'))
  assert.deepEqual(sessionStoreFindings(root), [])
  assert.deepEqual(sessionStoreBlockFindings(parse(read('session.yaml'))), [])

  // The issuer keeps only public keys; the intake backend holds its own private key.
  const intakeKey = JSON.parse(read('intake/key.json'))
  assert.ok(intakeKey.d, 'The intake backend holds a private key.')
  for (const id of ['application-intake', 'coordinator-application-reader', 'coordinator-review-producer',
    'coordinator-notices']) {
    const { keys } = JSON.parse(read(`identity/clients/${id}.jwks.json`))
    assert.deepEqual(keys.map(key => [key.kid, 'd' in key]), [[id, false]])
  }
  assert.equal(readlinkSync(join(root, 'identity/service.yaml')), join(service, 'service.yaml'))

  const runtime = parse(read('coordinator/admin/runtime.yaml'))
  assert.equal(runtime.deployment.runtimeRole, 'review_coordinator_runtime')
  assert.equal(runtime.connections.applications.baseUrl, 'http://127.0.0.1:8110/registry/applications')

  const edge = parse(read('casework/edge.yaml')).static_resources
  const upstreams = parse(read('casework/upstreams.yaml')).static_resources
  assert.deepEqual(edge.listeners.map(item => item.name).sort(),
    ['admin-pages', 'app_tcp', 'issuer_https', 'review-tasks', 'to_pages', 'to_registry'])
  assert.deepEqual(upstreams.listeners.map(item => item.name).sort(), ['applications_private',
    'from_backend_coordinator', 'from_backend_registry', 'from_registry', 'review-tasks'])
  const privateRoute = upstreams.listeners.find(item => item.name === 'applications_private')
  assert.deepEqual(privateRoute.address, { socket_address: { address: '127.0.0.1', port_value: 8110 } })
  // The desk pages run beside the function host and come in through relays.
  const functionRelay = parse(read('casework/function-relay.yaml')).static_resources
  assert.deepEqual(functionRelay.listeners.map(item => item.name).sort(), ['admin-pages', 'from_pages'])
  assert.deepEqual(functionHostRoutes(functionRelay), [])
  // The intake backend runs apart from the function host and reaches only
  // BReg and Coordinator, each through its own owner-only socket.
  const backendRelay = parse(read('casework/backend-relay.yaml')).static_resources
  assert.deepEqual(relayRoutes(backendRelay), [
    ['to_registry', '127.0.0.1:8100', 'pipe:/run/products-relay/backend-registry.sock'],
    ['to_coordinator', '127.0.0.1:8108', 'pipe:/run/products-relay/backend-coordinator.sock'],
  ])
  assert.deepEqual(relayRoutes(upstreams).filter(([name]) => name.startsWith('from_backend_')), [
    ['from_backend_registry', 'pipe:/run/products-relay/backend-registry.sock', '127.0.0.1:8100'],
    ['from_backend_coordinator', 'pipe:/run/products-relay/backend-coordinator.sock', '127.0.0.1:8108'],
  ])
  // On the products' side, each socket reaches only its own product, through
  // every listener bound on it.
  for (const [socket, target] of [['/run/products-relay/backend-registry.sock', '127.0.0.1:8100'],
    ['/run/products-relay/backend-coordinator.sock', '127.0.0.1:8108']]) {
    assert.deepEqual(socketRoutes(upstreams, socket), [['pipe:' + socket, target]])
  }
  assert.deepEqual(socketRoutes(upstreams, gatewayRegistrySocket), allowedGatewayRegistryRoutes)
  for (const listener of [...upstreams.listeners, ...functionRelay.listeners].filter(item => item.address.pipe)) {
    assert.equal(listener.address.pipe.mode, 0o600, listener.name)
  }
})

test('an operator can see and close the office work a stopped run leaves', { skip: !yamlModule }, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const root = mkdtempSync(join(tmpdir(), 'reviewed-notice-operator-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'trust'))
  writeFileSync(join(root, 'trust/postgres-ca.pem'), 'synthetic CA\n')
  const staged = spawnSync('node', [join(recipe, 'reviewed-notice/prepare-inputs.mjs'), root, yamlModule, service],
    { encoding: 'utf8' })
  assert.equal(staged.status, 0, staged.stderr)
  const read = path => parse(readFileSync(path, 'utf8'))

  const { workflow } = read(join(service, '../reviewed-notice/workflow.yaml'))
  assert.ok(workflow.deadlineFollowUp, 'The workflow hands work to an office at its deadline.')
  const { deployment } = read(join(root, 'coordinator/admin/runtime.yaml'))
  const served = deployment.workflows['reviewed-notice']
  const { clients } = read(join(root, 'identity/identity-deployment.yaml'))
  const { roles } = read(join(service, 'service.yaml'))
  for (const list of ['operatorProfiles', 'recoveryProfiles']) {
    assert.ok(served[list].length > 0, list + ' names nobody.')
    for (const name of served[list]) {
      assert.ok(deployment[list].includes(name), name)
      const profile = deployment.authentication.accessProfiles[name]
      assert.equal(profile.actsAs, 'operator')
      assert.deepEqual(profile.requiredScopes, ['coordinator:operate'])
      for (const id of profile.requesterClients) {
        const client = clients.find(item => item.id === id)
        assert.ok(client?.roles.some(role => roles[role].accessProfiles.coordinator?.includes(name)), id)
        const key = JSON.parse(readFileSync(join(root, 'operations/key.json'), 'utf8'))
        assert.equal(key.kid, id)
        assert.ok(key.d, 'The operations client holds its own private key.')
        assert.equal(statSync(join(root, 'operations/key.json')).mode & 0o777, 0o600)
      }
    }
  }
  assert.ok(!served.startingProfiles.some(name => served.operatorProfiles.includes(name)),
    'The client that starts runs does not operate them.')
})

test('the reviewed policy digest reaches the workflow and every fixture receipt', t => {
  const root = mkdtempSync(join(tmpdir(), 'reviewed-notice-policy-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const project = join(root, 'project')
  const example = join(service, '../reviewed-notice')
  cpSync(example, project, { recursive: true })
  const placeholder = 'sha256:' + 'b'.repeat(64)
  const digest = 'sha256:' + 'c'.repeat(64)
  const report = join(root, 'check.json')
  const bind = value => {
    writeFileSync(report, JSON.stringify({ policyBindings: [value] }))
    return spawnSync('node', [join(recipe, 'reviewed-notice/bind-review-policy.mjs'), report, project], { encoding: 'utf8' })
  }
  assert.notEqual(bind({ id: 'application-review', version: '2', digest }).status, 0)
  const bound = bind({ id: 'application-review', version: '1', digest })
  assert.equal(bound.status, 0, bound.stderr)
  assert.equal(bound.stdout, '')
  const files = ['functions.rhai', ...readdirSync(join(example, 'fixtures')).map(name => join('fixtures', name))]
  for (const file of files) {
    const [before, after] = [example, project].map(directory => readFileSync(join(directory, file), 'utf8'))
    assert.equal(after, before.replaceAll(placeholder, digest), file)
  }
  assert.ok(files.length > 2)
})
