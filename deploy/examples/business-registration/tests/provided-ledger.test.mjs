import assert from 'node:assert/strict'
import childProcess, { spawnSync } from 'node:child_process'
import { createHash, createPublicKey, randomBytes, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import { runInNewContext } from 'node:vm'
import connectionLiterals from './connection-literals.json' with { type: 'json' }
import { jwksDifferences } from './jwks-diff.mjs'
import { checkLedgerLogs, checkLedgerOutput, collectLedgerCredentials, prepareLedgerComparisons } from './ledger-logs.mjs'
import { eventually } from './live-function-faults.mjs'
import { proveLedgerIsolation, proveProvidedLedger, stageLedgerRollout } from './provided-ledger.mjs'
import { issuer, json, origin } from './reference-browser.mjs'

const runner = fs.readFileSync(new URL('run-reference.sh', import.meta.url), 'utf8')
const door = fs.readFileSync(new URL('door-proof.mjs', import.meta.url), 'utf8')
const config = '/input'
const composeArgs = ['compose', '--project-name', 'reference-breg-0123456789abcdef', '--file', join(config, 'connections.compose.json')]
const applicationContainer = 'a'.repeat(64)
const bundle = '/bundle'
const recordId = randomUUID()
const name = '0001_registration_markers.sql'
const manifest = {
  serviceId: 'register-business',
  connections: { ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: [name] } } },
}

// Exercise the runner after input verification, before preview setup or Compose.
function stageArtifacts(t, { candidate = false, profile = 'breg', claim = false, missing = false } = {}) {
  const paths = runner.indexOf('  binding=')
  const profileRead = runner.indexOf('  profile=$(jq')
  const start = runner.indexOf('prepare_candidate_images() {')
  const end = runner.indexOf('preview="$scratch/preview"')
  assert.ok(paths > 0 && profileRead > paths && runner.indexOf('trap cleanup EXIT') > profileRead)
  assert.ok(start > runner.indexOf('trap cleanup EXIT') && end > start)
  const root = fs.mkdtempSync(join(tmpdir(), 'ledger inputs-'))
  t.after(() => fs.rmSync(root, { recursive: true }))
  const stage = join(root, 'caller stage')
  const scratch = join(root, 'private scratch')
  fs.mkdirSync(stage)
  fs.mkdirSync(scratch, { mode: 0o700 })
  for (const file of ['breg', 'registry-session', 'rstack', 'client.tgz', 'inputs.json', 'sentinel']) {
    fs.writeFileSync(join(stage, file), randomBytes(32), { mode: 0o750 })
  }
  const target = join(root, 'external bregctl')
  if (!missing) fs.writeFileSync(target, randomBytes(32), { mode: 0o700 })
  fs.symlinkSync(target, join(stage, 'bregctl'))
  const script = [
    'umask 077',
    candidate ? runner.slice(paths, profileRead) : '',
    runner.slice(start, end),
    'printf "%s\\n" "$REFERENCE_ARTIFACTS" "${binding:-}" "${archive:-}"',
  ].join('\n')
  // A socket on stdin can make Bash read the host's bashrc before the fixture runs.
  const result = spawnSync('/bin/bash', ['--norc', '-euo', 'pipefail', '-c', script], {
    encoding: 'utf8', env: { PATH: '/usr/bin:/bin', REFERENCE_ARTIFACTS: stage, scratch,
      profile, candidate: String(candidate), claim: String(claim) },
  })
  return { stage, scratch, target, result }
}

for (const candidate of [false, true]) {
  test(`the ${candidate ? 'candidate' : 'local'} provided proof copies only its mounted executables`, t => {
    const { stage, scratch, target, result } = stageArtifacts(t, { candidate })
    assert.equal(result.status, 0, result.stderr)
    assert.equal(result.stderr, '')
    const [artifacts, binding, archive] = result.stdout.split('\n')
    assert.equal(artifacts, join(scratch, 'artifacts'))
    assert.equal(fs.statSync(artifacts).mode & 0o777, 0o700)
    const files = candidate ? ['bregctl', 'registry-session'] : ['breg', 'bregctl', 'registry-session']
    assert.deepEqual(fs.readdirSync(artifacts).sort(), files)
    for (const file of files) {
      const source = join(stage, file)
      const copy = join(artifacts, file)
      assert.ok(fs.lstatSync(copy).isFile())
      assert.notEqual(fs.statSync(copy).ino, fs.statSync(source).ino)
      assert.equal(fs.statSync(copy).mode, fs.statSync(source).mode)
      assert.deepEqual(fs.readFileSync(copy), fs.readFileSync(source))
    }
    assert.equal(fs.readlinkSync(join(stage, 'bregctl')), target)
    assert.ok(fs.existsSync(join(stage, 'sentinel')))
    if (candidate) {
      assert.equal(binding, join(stage, 'inputs.json'))
      assert.equal(archive, join(stage, 'client.tgz'))
    }
  })
}

test('a missing provisioner executable stops staging before Compose', t => {
  const { result } = stageArtifacts(t, { candidate: true, missing: true })
  assert.notEqual(result.status, 0)
  assert.match(result.stderr, /bregctl/u)
  assert.equal(result.stdout, '')
})

test('claim and Casework keep the original artifact directory', t => {
  for (const options of [{ claim: true }, { profile: 'casework' }]) {
    const { stage, scratch, result } = stageArtifacts(t, options)
    assert.equal(result.status, 0, result.stderr)
    assert.equal(result.stdout.split('\n')[0], stage)
    assert.deepEqual(fs.readdirSync(scratch), [])
  }
})

const ledgerCredential = 'connection-credentials/connection-ledger'
const adminInput = 'connections-admin/admin-database-url'
const postgresCa = 'trust/postgres-ca.pem'
const connectionInputs = ['connections.yaml', 'connections.compose.json', ledgerCredential, adminInput, postgresCa]

// Run the door proof's rollout with a synthetic Compose process and private inputs.
function rolloutFixture(t, candidate) {
  const { scratch, stage } = stageArtifacts(t, { candidate })
  const config = join(scratch, 'input')
  const bundle = join(scratch, 'bundle')
  const rolloutBundle = join(scratch, 'rollout-bundle')
  const overlay = join(config, 'connections.compose.json')
  const declarationDigest = 'a'.repeat(64)
  const exported = JSON.stringify({ ...manifest, declarationDigest })
  const pin = createHash('sha256').update(exported).digest('hex')
  for (const directory of [config, bundle, rolloutBundle]) fs.mkdirSync(directory)
  fs.writeFileSync(join(rolloutBundle, 'manifest.json'), exported)
  fs.writeFileSync(overlay, JSON.stringify({
    services: { application: { environment: { REGISTRY_FUNCTIONS_MANIFEST_SHA256: pin } } },
  }), { mode: 0o600 })
  for (const file of ['connections.yaml', ledgerCredential, adminInput, postgresCa]) {
    const path = join(config, file)
    fs.mkdirSync(dirname(path), { recursive: true })
    fs.writeFileSync(path, randomUUID(), { mode: file === postgresCa ? 0o644 : 0o600 })
  }
  const files = ['/recipe/compose.yaml', candidate ? '/release/scripts/candidate-host.compose.yaml' : '/recipe/compose.local.yaml',
    '/recipe/tests/browser-edge.compose.yaml', join(scratch, 'timed-session.compose.yaml'), overlay]
  const args = ['compose', '--env-file', '/dev/null', '--project-name', composeArgs[2], ...files.flatMap(path => ['--file', path])]
  const expected = {
    REFERENCE_CONFIG: config, REFERENCE_ARTIFACTS: join(scratch, 'artifacts'),
    REFERENCE_UID: '1234', REFERENCE_GID: '4321', REFERENCE_SESSION_DIGEST: 'sha256:' + (candidate ? '1' : '0').repeat(64),
    REGISTRY_FUNCTIONS_BUNDLE: rolloutBundle, REGISTRY_FUNCTIONS_BUNDLE_SHA256: 'b'.repeat(64),
  }
  if (candidate) {
    fs.mkdirSync(join(scratch, 'host'))
    fs.mkdirSync(join(config, 'breg/admin'), { recursive: true })
    Object.assign(expected, {
      REFERENCE_HOST: join(scratch, 'host'), CANDIDATE_BREG_ADMIN_DIR: join(config, 'breg/admin'),
      CANDIDATE_BREG_IMAGE: 'ghcr.io/registrystack/registry-service-runtime-candidate@sha256:' + '2'.repeat(64),
      CANDIDATE_TOOLS_IMAGE: 'ghcr.io/registrystack/registry-service-tools-candidate@sha256:' + '3'.repeat(64),
      CANDIDATE_SESSION_IMAGE: 'ghcr.io/registrystack/registry-session-candidate@' + expected.REFERENCE_SESSION_DIGEST,
    })
  }
  const bundleDigest = 'c'.repeat(64)
  const env = {
    ...expected, REGISTRY_FUNCTIONS_BUNDLE: bundle, REGISTRY_FUNCTIONS_BUNDLE_SHA256: bundleDigest,
    REFERENCE_ROLLOUT_BUNDLE: rolloutBundle, REFERENCE_ROLLOUT_SHA256: expected.REGISTRY_FUNCTIONS_BUNDLE_SHA256,
    REFERENCE_PASSWORD: randomUUID(), DATABASE_URL: 'postgresql://admin:' + randomUUID() + '@postgres/postgres',
    DOCKER_CONFIG: stage,
  }
  const calls = []
  const start = door.indexOf('const rolloutBundle =')
  const end = door.indexOf('const rolled =', start)
  assert.ok(start > 0 && end > start)
  const run = (providedLedger = true) => runInNewContext('(async () => {\n' + door.slice(start, end) + '})()', {
    stageLedgerRollout, assert, config, bundle, bundleDigest, declarationDigest, composeArgs: args, providedLedger,
    join, readFileSync: fs.readFileSync, process: { env }, route: '/register',
    served: async () => ({ status: 405 }), scanLogs() {},
    compose(...command) {
      calls.push({ args: [...args, ...command], inherited: Object.keys(expected).filter(key => Object.hasOwn(env, key)) })
      return 'd'.repeat(64)
    },
    docker: () => '2026-01-01T10:00:00Z',
  })
  return { run, env, args, expected, calls, scratch, stage }
}

for (const candidate of [false, true]) {
  test(`the ${candidate ? 'candidate' : 'local'} rollout uses only the private Compose file for its active inputs`, async t => {
    const { run, args, expected, calls, scratch } = rolloutFixture(t, candidate)
    const original = [...args]
    await run()
    const { args: command, inherited } = calls.at(-1)
    const path = command[2]
    assert.ok(path.startsWith(scratch + '/') && !path.startsWith(expected.REFERENCE_CONFIG + '/'))
    original[2] = path
    assert.ok(isDeepStrictEqual(command, [...original, 'up', '--wait', '--wait-timeout', '60', '--no-deps',
      '--no-build', '--pull', 'never', '--force-recreate', 'application']))
    assert.ok(isDeepStrictEqual(args, original))
    assert.equal(fs.statSync(path).mode & 0o777, 0o600)
    const lines = fs.readFileSync(path, 'utf8').trimEnd().split('\n')
    assert.ok(isDeepStrictEqual(lines.sort(), Object.entries(expected).map(([key, value]) => `${key}='${value}'`).sort()))
    assert.deepEqual(inherited, [])
  })
}

test('missing or unsafe Compose inputs and stale manifest pins refuse the rollout without values', async t => {
  for (const change of [
    ({ env }) => fs.chmodSync(join(env.REFERENCE_CONFIG, ledgerCredential), 0o640),
    ({ env }) => fs.chmodSync(join(env.REFERENCE_CONFIG, adminInput), 0o640),
    ({ env }) => { delete env.REFERENCE_UID },
    ({ env }) => { delete env.REFERENCE_HOST },
    ({ env }) => { delete env.CANDIDATE_BREG_IMAGE },
    ({ env }) => { delete env.CANDIDATE_TOOLS_IMAGE },
    ({ env }) => { env.CANDIDATE_TOOLS_IMAGE = env.CANDIDATE_BREG_IMAGE },
    ({ env }) => { env.REFERENCE_SESSION_DIGEST = '\n' + randomUUID() },
    ({ env, stage }) => { env.REFERENCE_ARTIFACTS = stage },
    ({ args, stage }) => { args[2] = join(stage, 'sentinel') },
    ({ env }) => { fs.appendFileSync(join(env.REFERENCE_ROLLOUT_BUNDLE, 'manifest.json'), ' ') },
  ]) {
    const fixture = rolloutFixture(t, true)
    change(fixture)
    await assert.rejects(fixture.run(), error => error.message === 'Could not stage the ledger rollout.' && !error.cause)
    assert.ok(!fixture.calls.some(call => call.args.includes('up')))
  }
})

test('invalid rollout digests and unreadable manifests fail without the input', async t => {
  const { run, env, calls } = rolloutFixture(t, false)
  const digest = env.REFERENCE_ROLLOUT_SHA256
  env.REFERENCE_ROLLOUT_SHA256 = randomUUID()
  await assert.rejects(run(), error => error.message === 'A code-only export must change the bundle digest.')
  env.REFERENCE_ROLLOUT_SHA256 = digest
  fs.writeFileSync(join(env.REFERENCE_ROLLOUT_BUNDLE, 'manifest.json'), randomUUID())
  await assert.rejects(run(), error => error.message === 'Could not read the rollout manifest.' && !error.cause)
  assert.deepEqual(calls, [])
})

test('a symlink at the rollout destination cannot displace a caller input', async t => {
  const { run, scratch, stage } = rolloutFixture(t, false)
  const sentinel = join(stage, 'sentinel')
  const original = fs.readFileSync(sentinel)
  const destination = join(scratch, 'reference.env')
  fs.symlinkSync(sentinel, destination)
  await assert.rejects(run(), error => error.message === 'Could not stage the ledger rollout.' && !error.cause)
  assert.ok(fs.readlinkSync(destination) === sentinel && fs.readFileSync(sentinel).equals(original))
})

test('the other profiles roll out through the existing shell environment', async t => {
  const { run, args, env, expected } = rolloutFixture(t, false)
  args.splice(-2)
  await run(false)
  assert.equal(args[2], '/dev/null')
  assert.equal(env.REGISTRY_FUNCTIONS_BUNDLE, expected.REGISTRY_FUNCTIONS_BUNDLE)
  assert.equal(env.REGISTRY_FUNCTIONS_BUNDLE_SHA256, expected.REGISTRY_FUNCTIONS_BUNDLE_SHA256)
})

test('only the provided overlay checks registration, rotation, retention and streams before fault injection and rollout', async () => {
  const start = door.indexOf('\n', door.indexOf('Two successful calls with one attempt key'))
  const end = door.indexOf('const proveFaults')
  assert.ok(start > 0 && end > start && end < door.indexOf('const beforeRollout'))
  const calls = []
  const inputs = { config, composeArgs, applicationContainer, bundle, manifest, recordId }
  const streamIds = { 'disconnect-stream': 'a'.repeat(32) }
  let reads = 0
  const context = {
    ...inputs, join, randomUUID, route: '/register', json: answer => answer,
    appPort: '31415',
    registrar: {
      async app(route, request) {
        calls.push([route, request.method, request.headers['Idempotency-Key'], request.body.registrationNumber])
        return { status: 200, recordId: freshId }
      },
      cookieHeader() {
        assert.ok(this === context.registrar)
        return 'synthetic=registrar'
      },
    },
    async proveFunctionStreams(options) {
      assert.ok(options.appPort === context.appPort && options.config === config)
      for (const path of ['/api/functions/large-download', '/api/functions/sse-answer']) {
        assert.ok(await options.cookieHeader(path) === 'synthetic=registrar')
      }
      calls.push('streams')
      return streamIds
    },
    eventually, served: call => call(), checkLedgerOutput,
    spawnSync(command, args, options) {
      assert.ok(command === 'docker' && args.length === 2 && args[0] === 'logs' && args[1] === replacement)
      assert.ok(options.encoding === 'utf8' && options.maxBuffer > 0 && options.maxBuffer <= 16 << 20)
      assert.equal(options.timeout, 60_000)
      return { status: 0, stdout: 'host outcome', stderr: ++reads === 1 ? 'pending' : 'complete' }
    },
    functionStreamLogsMatch(ids, output) {
      assert.ok(ids === streamIds)
      calls.push(output === 'pending' ? 'pending logs' : 'checked logs')
      return output === 'complete'
    },
    proveProvidedLedger({ passwords, ...args }) {
      assert.ok(passwords?.has('prior'))
      calls.push({ ...args })
      return {
        verifyRepeat(since) {
          calls.push(['repeat', since])
          return 'e'.repeat(64)
        },
        async rotate({ register }) {
          calls.push('rotate')
          calls.push(await register())
          return replacement
        },
        verifyRetention(config, container) { calls.push(['retention', config, container]) },
      }
    },
    proveLedgerIsolation({ passwords, ...args }) {
      assert.ok(passwords?.has('prior'))
      calls.push({ ...args })
    },
    collectLedgerCredentials(_config, passwords) { passwords.add('prior') },
    checkLedgerLogs() { calls.push('scan') },
    compose(...args) { calls.push(args) },
    Date: { now: () => calls.length },
  }
  const freshId = randomUUID()
  const replacement = 'f'.repeat(64)
  const request = door.slice(door.indexOf('function registrationRequest()'), door.indexOf('const beforeRegistration ='))
  const body = request + door.slice(start, end) + '}\nproveDoors()'
  await runInNewContext(body, { ...context, composeArgs: composeArgs.slice(0, 3) })
  assert.equal(calls.length, 0)
  await runInNewContext(body, context)
  assert.deepEqual(calls.splice(-2), ['pending logs', 'checked logs'])
  assert.equal(calls.pop(), 'streams')
  assert.deepEqual(calls.pop(), ['retention', config, replacement])
  assert.equal(calls.at(-1), freshId)
  const [route, method, key, number] = calls.at(-2)
  assert.equal(route, '/register')
  assert.equal(method, 'POST')
  assert.match(key, /^[0-9a-f-]{36}$/u)
  assert.match(number, /^DOOR-[0-9a-f]{8}$/u)
  assert.deepEqual(calls.slice(0, -2), [
    { composeArgs, applicationContainer, bundle, manifest, recordId },
    'scan', ['up', '--wait', '--wait-timeout', '60', '--no-build', '--pull', 'never'], ['repeat', 2],
    { config, composeArgs, applicationContainer: 'e'.repeat(64), manifest },
    'rotate',
  ])
})

const postgres = 'b'.repeat(64)
const postgresImage = 'sha256:' + '7'.repeat(64)
const provisioner = 'c'.repeat(64)
const started = '2026-01-01T10:00:02.123456789Z'
const finished = '2026-01-01T10:00:03.123456789Z'
const database = 'db_register_business_ledger_4f7fb122dfd15006'
const role = 'rw_register_business_ledger_4f7fb122dfd15006'
const report = `connection ledger
created  role.function
created  database.create
applied  database.mark
applied  database.revoke-public
applied  database.grant-connect
applied  database.allow-connections
applied  schema.public
database: ${database}
role: ${role}
`
const marker = { record_id: recordId, database, role }
const present = report.replaceAll('created', 'present').replace('present  database.create',
  'applied  role.password\npresent  database.create')
const repeatStart = '2026-01-01T10:01:00.123456789Z'
const repeatFinish = '2026-01-01T10:01:01.123456789Z'
const bytes = Buffer.from('CREATE TABLE public.registration_markers (record_id uuid PRIMARY KEY);\n')
const migration = { version: 1, name, sha256: createHash('sha256').update(bytes).digest('hex') }

function fixture(t, args = composeArgs, scratch = '/') {
  const config = join(scratch, 'input')
  const bundle = join(scratch, 'bundle')
  const passwords = new Set()
  const inputs = { composeArgs: args, applicationContainer, bundle, manifest: structuredClone(manifest), recordId, passwords }
  const state = {
    passwords,
    application: applicationContainer,
    postgresState: 'running 0 2026-01-01T10:00:01Z -',
    applicationState: 'running 0 2026-01-01T10:00:04Z -',
    id: provisioner,
    status: 'exited 0 ' + started + ' ' + finished,
    report,
    bytes,
    result: { markers: [marker], migrations: [migration] },
  }
  t.mock.method(fs, 'readFileSync', path => {
    if (path === join(scratch, 'ledger-comparisons')) return state.comparisons
    if (path === join(config, 'connections-admin/admin-database-url')) return state.admin
    if (path === join(config, 'connection-credentials/connection-ledger')) return JSON.stringify(state.credential)
    if (state.passwordFiles?.has(path)) return state.passwordFiles.get(path)
    if (state.mappingFiles?.has(path)) return state.mappingFiles.get(path)
    if (path === join(config, 'connections.compose.json')) return 'overlay\n'
    if (path !== join(bundle, 'migrations/ledger', name)) throw new Error('Unexpected input')
    return state.bytes
  })
  t.mock.method(childProcess, 'spawnSync', (command, args, options) => {
    const { input } = options
    if (command === 'python3' && state.renderMapped) return state.renderMapped(args, options)
    if (state.rotation && command === 'python3') {
      state.steps.push('render')
      if (state.credential || !isDeepStrictEqual(args, ['-B', fileURLToPath(new URL('../render-connections.py', import.meta.url)),
        '--manifest', join(bundle, 'manifest.json'), '--mapping', join(config, 'connections.yaml'),
        '--credential-directory', join(config, 'connection-credentials')])) throw new Error('Unexpected render')
      if (!state.omitCredential) state.credential = { user: role, password: state.rotated }
      return state.render
    }
    if (state.backup) return state.backup(command, args)
    if (command !== 'docker') throw new Error('Unexpected tool')
    const ok = stdout => ({ stdout, status: 0, stderr: randomUUID() })
    if (isDeepStrictEqual(args, [...inputs.composeArgs, '--profile', 'setup', 'ps', '--all', '--quiet'])) return ok(state.application)
    if (isDeepStrictEqual(args, ['logs', state.application])) {
      if (state.log) state.steps.push('scan')
      return state.log ?? { status: 0, stdout: '', stderr: '' }
    }
    if (isDeepStrictEqual(args, [...inputs.composeArgs, 'ps', '--all', '--quiet', 'connections-provision'])) return ok(state.id)
    if (isDeepStrictEqual(args, [...inputs.composeArgs, 'ps', '--quiet', 'postgres'])) return ok(postgres)
    if (state.readCatalog && isDeepStrictEqual(args, ['inspect', '--format', '{{.Image}}', postgres])) return ok(postgresImage)
    if (state.readCatalog && args[0] === 'run' && args.includes('psql')) return state.readCatalog(args, input)
    if (isDeepStrictEqual(args, ['inspect', '--format',
      '{{(index .NetworkSettings.Networks "reference-breg-0123456789abcdef_database").IPAddress}}', postgres])) {
      return ok(connectionLiterals.allowed[0])
    }
    if (isDeepStrictEqual(args, [...inputs.composeArgs, 'ps', '--quiet', 'application'])) return ok(state.application)
    if (isDeepStrictEqual(args, ['inspect', '--format', '{{index .Config.Labels "com.docker.compose.oneoff"}}', ...state.id.split('\n')])) {
      return ok(state.id.split('\n').map(id => id === state.oneOff ? 'True' : 'False').join('\n'))
    }
    const format = '{{.State.Status}} {{.State.ExitCode}} {{.State.StartedAt}} {{.State.FinishedAt}}'
    if (isDeepStrictEqual(args, ['inspect', '--format', format, postgres, state.id.split('\n').at(-1), state.application])) {
      return ok([state.postgresState, state.status, state.applicationState].join('\n'))
    }
    if (isDeepStrictEqual(args, ['logs', '--since', state.status.split(' ')[2], state.id.split('\n').at(-1)])) return ok(state.report)
    if (state.rotation && args[7] === '-e' && isDeepStrictEqual(args.slice(0, 7), ['exec', '-i', '--workdir', '/app',
      state.application, '/usr/local/bin/node', '--input-type=commonjs'])) {
      state.steps.push('authenticate')
      state.auth = args[8]
      if (input !== state.original || args.some(arg => arg.includes(state.original) || arg.includes(state.rotated))) {
        throw new Error('Unexpected probe input')
      }
      return state.authResult ?? ok('ok')
    }
    if (isDeepStrictEqual(args, ['exec', '-i', '--workdir', '/app', state.application,
      '/usr/local/bin/node', '--input-type=commonjs', '-'])) {
      state.script = input
      if (state.rotation) {
        if (input.includes(state.original) || input.includes(state.rotated)) throw new Error('Unexpected probe input')
        const fresh = input.includes(state.freshId)
        state.steps.push(fresh ? 'fresh' : 'original')
        if (fresh) return ok(JSON.stringify({ markers: state.freshMarkers, migrations: [migration] }))
      }
      return state.failure ?? ok(JSON.stringify(state.result))
    }
    throw new Error('Unexpected Docker invocation')
  })
  return { state, inputs, check: () => proveProvidedLedger(inputs) }
}

for (const helper of ['first read', 'repeat startup']) {
  test('the provided door refuses a credential on ' + helper + ' stderr with clean service logs', async t => {
    const { state, inputs } = fixture(t)
    state.steps = []
    state.credential = { user: role, password: randomBytes(32).toString('base64url') }
    mockComparisonFile(t, state, '/')
    mockLedgerLogs(t, state, { config }, composeArgs)
    if (helper === 'first read') {
      state.failure = { status: 0, stdout: JSON.stringify(state.result), stderr: state.admin }
    }
    const start = door.indexOf('const providedLedger =')
    const end = door.indexOf('const proveFaults', start)
    const tail = door.indexOf('const proofResult =')
    const compose = door.slice(door.indexOf('function compose('), door.indexOf('function docker('))
    const body = '(async () => {\n' + compose + door.slice(start, end) + '}\n' + door.slice(tail) + '})()'
    const output = []
    const error = await runInNewContext(body, {
      ...inputs, checkLedgerLogs, checkLedgerOutput, collectLedgerCredentials, join, config, proveProvidedLedger,
      spawnSync(command, args) {
        assert.ok(command === 'docker' && args.includes('up'))
        state.steps.push('up')
        return { status: 0, stdout: '', stderr: state.admin }
      },
      console: { log() { output.push('proof') }, error() { output.push('error') } },
    }).then(() => undefined, error => error)
    const first = helper === 'first read'
    assert.deepEqual(state.steps, first ? ['scan'] : ['scan', 'up', 'scan'])
    assert.ok(state.script && output.length === 0)
    assert.ok(error?.message === (first ? 'Could not verify the registration and migration in the provided ledger.'
      : 'Could not repeat startup for the ledger proof.') && !error.cause && Object.keys(error).length === 0)
  })
}

function repeatFixture(t) {
  const { state, check } = fixture(t)
  const { verifyRepeat: verify } = check()
  const firstScript = state.script
  state.script = undefined
  state.status = 'exited 0 ' + repeatStart + ' ' + repeatFinish
  state.report = present
  return { state, firstScript, repeat: (since = Date.parse('2026-01-01T10:01:00Z')) => verify(since) }
}

function refuses(check, message) {
  let failure
  try {
    check()
  } catch (error) {
    failure = error
  }
  assert.ok(failure?.message === message && !failure.cause && Object.keys(failure).length === 0)
}

test('the fresh one-shot must exit successfully between database and application startup', t => {
  const { state, check } = fixture(t)
  const failure = 'Could not verify creation of the provided ledger.'
  for (const id of ['', provisioner + '\n' + provisioner]) {
    state.id = id
    refuses(check, failure)
  }
  state.id = provisioner
  for (const status of ['running 0 ' + started, 'exited 1 ' + started, 'exited 0 invalid', 'exited 0 2026-01-01T09:00:00Z']) {
    state.status = status + ' ' + finished
    refuses(check, failure)
  }
  state.status = 'exited 0 ' + started + ' 2026-01-01T10:00:05Z'
  refuses(check, failure)
  assert.ok(!state.script)
})

test('old, mixed, partial and unrelated provisioner output cannot prove creation', t => {
  const { state, check, inputs } = fixture(t)
  for (const output of ['', report + report, report.replace('ledger', 'other'), report.replace('created', 'present'),
    report.replace('created  database.create', 'present  database.create'), report.replace(database, randomUUID()),
    report.replace(role, randomUUID()), report.replace('created  role.function\n', '')]) {
    state.report = output
    refuses(check, 'Could not verify creation of the provided ledger.')
  }
  state.report = report
  inputs.manifest.serviceId = 'other'
  refuses(check, 'Could not verify creation of the provided ledger.')
  assert.ok(!state.script)
})

test('require one matching registration and the entire migration ledger with its exact file digest', t => {
  const { state, check, inputs } = fixture(t)
  check()
  const failure = 'Could not verify the registration and migration in the provided ledger.'
  for (const markers of [[], [marker, marker], [{ ...marker, record_id: randomUUID() }],
    [{ ...marker, role: 'other' }], [{ ...marker, database: 'other' }]]) {
    state.result.markers = markers
    refuses(check, failure)
  }
  state.result.markers = [marker]
  for (const migrations of [[], [migration, migration], [{ ...migration, name: '0001_other.sql' }],
    [{ ...migration, version: 2 }], [{ ...migration, sha256: '0'.repeat(64) }]]) {
    state.result.migrations = migrations
    refuses(check, failure)
  }
  state.result.migrations = [migration]
  state.bytes = bytes.subarray(0, -1)
  refuses(check, failure)
  state.bytes = bytes
  for (const files of [[], [name, '0002_other.sql']]) {
    inputs.manifest.connections.ledger.migrations.files = files
    refuses(check, failure)
  }
})

test('Docker failures, bad database output and parser errors stay private', t => {
  const { state, check } = fixture(t)
  const canary = randomUUID()
  for (const status of [0, 1]) {
    state.failure = { status, stderr: canary, stdout: canary }
    refuses(check, 'Could not verify the registration and migration in the provided ledger.')
  }
  childProcess.spawnSync.mock.mockImplementation(() => { throw new Error(canary) })
  refuses(check, 'Could not verify creation of the provided ledger.')
})

test('ordinary up reads the same Record over verified TLS even when the application stays up', t => {
  const { state, firstScript, repeat } = repeatFixture(t)
  repeat()
  assert.ok(state.script === firstScript)
  state.id = 'd'.repeat(64)
  state.application = 'e'.repeat(64)
  state.script = undefined
  assert.equal(repeat(), state.application)
  assert.ok(state.script === firstScript)
})

test('only the main provisioner can prove reuse when ps includes a sibling one-off', t => {
  const { state, repeat } = repeatFixture(t)
  state.oneOff = 'f'.repeat(64)
  state.id = state.oneOff + '\n' + provisioner
  assert.equal(repeat(), applicationContainer)
  state.id = state.oneOff
  refuses(repeat, 'Could not verify reuse of the provided ledger.')
})

test('repeat requires a successful one-shot started by this up, even for a different container', t => {
  const { state, repeat } = repeatFixture(t)
  state.status = 'exited 0 ' + started + ' ' + finished
  refuses(() => repeat(Date.parse(started)), 'Could not verify reuse of the provided ledger.')
  state.id = 'd'.repeat(64)
  for (const status of ['exited 0 ' + started + ' ' + finished,
    'exited 0 2026-01-01T10:00:59Z ' + repeatFinish, 'exited 0 invalid ' + repeatFinish,
    'exited 0 ' + repeatStart + ' ' + finished, 'running 0 ' + repeatStart + ' ' + repeatFinish,
    'exited 1 ' + repeatStart + ' ' + repeatFinish]) {
    state.status = status
    refuses(repeat, 'Could not verify reuse of the provided ledger.')
  }
  assert.ok(!state.script)
})

test('only the exact present report for this service can prove reuse', t => {
  const { state, repeat } = repeatFixture(t)
  for (const output of ['', report, report + present, present + present, present.replace('present', 'created'),
    present.replace('present  database.create', 'created  database.create'), present.replace('applied  role.password\n', ''),
    present.replace(database, randomUUID()), present.replace(role, randomUUID()), present.replace('ledger', 'other')]) {
    state.report = output
    refuses(repeat, 'Could not verify reuse of the provided ledger.')
  }
  assert.ok(!state.script)
})

test('repeat checks the original marker, database, role and single migration against the first read', t => {
  const { state, repeat } = repeatFixture(t)
  const failure = 'Could not verify the registration and migration in the provided ledger.'
  for (const markers of [[], [{ ...marker, record_id: randomUUID() }], [{ ...marker, database: 'other' }],
    [{ ...marker, role: 'other' }]]) {
    state.result.markers = markers
    refuses(repeat, failure)
  }
  state.result.markers = [marker]
  state.bytes = bytes.subarray(0, -1)
  const changed = { ...migration, sha256: createHash('sha256').update(state.bytes).digest('hex') }
  for (const migrations of [[], [migration, migration], [changed]]) {
    state.result.migrations = migrations
    refuses(repeat, failure)
  }
  state.failure = { status: 1, stderr: randomUUID(), stdout: randomUUID() }
  refuses(repeat, failure)
})

function runProbe(script, Client, process, { user, password, ca, original }) {
  function readFileSync(path) {
    if (path === 0) return original
    if (path === '/run/secrets/functions/connection-ledger') return JSON.stringify({ user, password })
    if (path === '/run/secrets/functions/connection-ledger-ca.pem') return ca
    throw new Error('Unexpected file')
  }
  return runInNewContext(script, {
    process, require: id => ({ pg: { Client }, 'node:fs': { readFileSync }, 'node:tls': { checkServerIdentity: name => name } })[id],
  })
}

test('a separate client reads through the relay as the generated role with the recipe CA and server name', async t => {
  const { state, check } = fixture(t)
  check()
  const password = randomUUID()
  const ca = randomUUID()
  let user = role
  let options
  let output
  let closed = 0
  let refused = false
  class Client {
    constructor(config) { options = config }
    async connect() { if (refused) throw new Error(password) }
    async query(sql, params) {
      if (/current_database\(\).*current_user.*record_id.*FROM public\.registration_markers WHERE record_id = \$1/su.test(sql)
        && params.length === 1 && params[0] === recordId) return { rows: [marker] }
      if (sql === 'SELECT version, name, sha256 FROM public.registry_migrations') return { rows: [migration] }
      throw new Error('Unexpected query')
    }
    async end() { closed++ }
  }
  const process = { stdout: { write(value) { output = JSON.parse(value) } } }
  const run = () => runProbe(state.script, Client, process, { user, password, ca })
  await run()
  assert.ok(isDeepStrictEqual(output, state.result))
  assert.ok(options.host === 'connection-ledger' && options.port === 15432 && options.database === database)
  assert.ok(options.user === role && options.password === password && options.ssl.ca === ca)
  assert.ok(options.ssl.rejectUnauthorized && options.ssl.checkServerIdentity('connection-ledger', {}) === 'postgres')
  assert.equal(closed, 1)
  refused = true
  await run()
  assert.equal(process.exitCode, 1)
  assert.equal(closed, 2)
  options = undefined
  process.exitCode = undefined
  user = 'other'
  await run()
  assert.equal(process.exitCode, 1)
  assert.ok(!options)
})

const appendExisting = fs.constants.O_WRONLY | fs.constants.O_APPEND

function mockComparisonFile(t, state, scratch) {
  t.mock.method(fs, 'writeFileSync', (path, data, options) => {
    if (path !== join(scratch, 'ledger-comparisons') || options.mode !== 0o600) throw new Error('Unexpected write')
    if (options.flag === 'wx' && !state.comparisons) state.comparisons = data
    else if (options.flag === appendExisting && state.comparisons) state.comparisons += data
    else throw new Error('Unexpected comparison write')
  })
}

function rotationFixture(t, args, scratch = '/') {
  const config = join(scratch, 'input')
  const { state, check } = fixture(t, args, scratch)
  const ledger = check()
  t.mock.method(Date, 'now', () => Date.parse('2026-01-01T10:01:00Z'))
  const freshId = randomUUID()
  const original = randomBytes(32).toString('base64url')
  Object.assign(state, {
    rotation: true, steps: [], original, rotated: randomBytes(32).toString('base64url'),
    credential: { user: role, password: original }, render: { status: 0, stdout: 'overlay\n', stderr: 'Rendered overlay.\n' },
    freshId, freshMarkers: [{ ...marker, record_id: freshId }], replacement: 'e'.repeat(64),
    status: 'exited 0 ' + repeatStart + ' ' + repeatFinish, report: present,
  })
  t.mock.method(fs, 'unlinkSync', path => {
    if (path !== join(config, 'connection-credentials/connection-ledger')) throw new Error('Unexpected credential')
    state.steps.push('remove')
    state.credential = undefined
  })
  mockComparisonFile(t, state, scratch)
  const inputs = {
    config,
    compose(...args) {
      if (args.some(arg => arg.includes(state.original) || arg.includes(state.rotated))) throw new Error('Unexpected input')
      state.steps.push(args)
      if (args.includes('--force-recreate')) state.application = state.replacement
    },
    scanLogs() {
      state.comparisons ??= JSON.stringify([original])
      state.steps.push('scan')
    },
    async register() {
      state.steps.push('register')
      return state.freshId
    },
  }
  return { state, inputs, ...ledger, run: () => ledger.rotate(inputs) }
}

test('rotation accepts benign helper stderr, deploys and replaces the host before proving both writes', async t => {
  const { state, inputs, run } = rotationFixture(t)
  mockLedgerLogs(t, state, inputs, composeArgs)
  assert.ok(await run() === state.replacement)
  assert.deepEqual(state.steps, [
    'scan', 'remove', 'render', ['up', '-d', '--no-build', '--pull', 'never'],
    'scan', ['up', '-d', '--no-build', '--pull', 'never', '--force-recreate', 'application'],
    'register', 'original', 'fresh', 'authenticate',
  ])
})

for (const [helper, step, generation, change] of [
  ['render', 'render', 'original', state => { state.render.stderr = state.original }],
  ['render', 'render', 'rotated', state => { state.render.stderr = state.rotated }],
  ['exec', 'authenticate', 'original', state => { state.authResult = { status: 0, stdout: 'ok', stderr: state.original } }],
]) {
  test(`rotation refuses the ${generation} password on successful ${helper} stderr with clean service logs`, async t => {
    const { state, inputs, run } = rotationFixture(t)
    mockLedgerLogs(t, state, inputs, composeArgs)
    change(state)
    const error = await run().then(() => undefined, error => error)
    assert.ok(state.steps.includes('scan') && state.steps.includes(step))
    if (step === 'render') assert.equal(state.steps.at(-1), 'render')
    assert.ok(error?.message === 'Could not verify rotation of the provided ledger credential.'
      && !error.cause && Object.keys(error).length === 0)
  })
}

test('a failed render without a replacement still checks both attached streams privately', async t => {
  const { state, inputs, run } = rotationFixture(t)
  mockLedgerLogs(t, state, inputs, composeArgs)
  state.omitCredential = true
  const streams = []
  state.render = {
    status: 1,
    get stdout() { streams.push('stdout'); return state.admin },
    get stderr() { streams.push('stderr'); return state.original },
  }
  await assert.rejects(run, error => error.message === 'Could not verify rotation of the provided ledger credential.'
    && !error.cause && Object.keys(error).length === 0)
  assert.ok(streams.includes('stdout') && streams.includes('stderr'))
  assert.deepEqual(state.steps, ['scan', 'remove', 'render'])
})

for (const [detail, change] of [
  ['non-fixture path', (state, inputs) => { inputs.config = '/other' }],
  ['another role', state => { state.credential.user = siblingRole }],
  ['failed render', state => { state.render.status = 1 }],
  ['different overlay', state => { state.render.stdout = state.original }],
  ['different credential-free overlay', state => { state.render.stdout = 'other overlay\n' }],
  ['failed up', (state, inputs) => { inputs.compose = () => { throw new Error(state.original) } }],
  ['stale report', state => { state.status = 'exited 0 ' + started + ' ' + finished }],
  ['same application', state => { state.replacement = applicationContainer }],
  ['failed registration', (state, inputs) => { inputs.register = () => { throw new Error(state.rotated) } }],
  ['replayed registration', state => { state.freshId = recordId }],
  ['lost original marker', state => { state.result.markers = [] }],
  ['changed migration', state => { state.result.migrations = [] }],
  ['missing fresh marker', state => { state.freshMarkers = [] }],
  ['failed authentication probe', state => { state.authResult = { status: 1, stdout: '', stderr: state.original } }],
  ['missing refusal', state => { state.authResult = { status: 0, stdout: state.rotated, stderr: '' } }],
  ['empty refusal result', state => { state.authResult = { status: 0, stdout: '', stderr: '' } }],
]) {
  test('rotation refuses with no values for ' + detail, async t => {
    const { state, inputs, run } = rotationFixture(t)
    change(state, inputs)
    await assert.rejects(run, error => error.message === 'Could not verify rotation of the provided ledger credential.'
      && !error.cause && Object.keys(error).length === 0)
    if (detail === 'non-fixture path' || detail === 'another role') assert.ok(!state.steps.includes('remove'))
  })
}

test('rotation requires a fresh verified TLS login followed by password authentication refusal on the same database', async t => {
  const { state, run } = rotationFixture(t)
  await run()
  const ca = randomUUID()
  async function probe(code, failControl = false) {
    const opened = []
    let closed = 0
    class Client {
      constructor(options) {
        opened.push(options)
        this.control = opened.length === 1
      }
      async connect() {
        if (this.control ? !failControl : !code) return
        throw Object.assign(new Error(state.original), { code })
      }
      async end() { closed++ }
    }
    const process = { stdout: { write(value) { process.output = value } } }
    await runProbe(state.auth, Client, process, { user: role, password: state.rotated, ca, original: state.original })
    assert.equal(opened.length, failControl ? 1 : 2)
    assert.equal(closed, opened.length)
    for (const [index, options] of opened.entries()) {
      assert.ok(options.host === 'connection-ledger' && options.port === 15432 && options.database === database)
      assert.ok(options.user === role && options.password === (index ? state.original : state.rotated))
      assert.ok(options.ssl.ca === ca && options.ssl.rejectUnauthorized && options.ssl.checkServerIdentity('', {}) === 'postgres')
    }
    const refused = !failControl && code === '28P01'
    assert.equal(process.exitCode, refused ? undefined : 1)
    assert.ok(process.output === (refused ? 'ok' : undefined))
  }
  await probe('28P01', true)
  for (const code of ['28P01', undefined, '28000', '42501', 'ECONNREFUSED', 'ERR_TLS_CERT_ALTNAME_INVALID']) await probe(code)
})

const volumeNames = ['postgres-data', 'issuer-certs', 'issuer-secrets']
const archiveNames = [...volumeNames, 'reference-config', 'outside-inputs'].map(name => name + '.tgz')
const archiveImage = 'ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8'

// Only run unprivileged tools on the synthetic files. Map each read-only
// volume to a separate directory and record the full Docker invocation.
function mockArchives(t, scratch, evidence, steps) {
  const backup = join(scratch, 'backup')
  const lstat = fs.lstatSync
  t.mock.method(fs, 'lstatSync', (path, ...args) => {
    const info = lstat(path, ...args)
    if (info && path.startsWith(backup + '/')) info.uid = 0
    if (path === evidence.foreignDirectory) info.uid += 1
    return info
  })
  for (const name of volumeNames) {
    fs.mkdirSync(join(scratch, name))
    fs.writeFileSync(join(scratch, name, 'data'), randomUUID())
  }
  evidence.commands = []
  let volume = 0
  evidence.archive = (command, args) => {
    evidence.commands.push([command, ...args])
    let tool
    let params
    if (command === 'docker' && args[0] === 'run') {
      const name = volumeNames[volume++]
      tool = 'tar'
      params = args.slice(args.indexOf('tar') + 1).map(arg =>
        arg === '/from' ? join(scratch, name) : arg.replace(/^\/to\//u, backup + '/'))
    } else if (command === 'sudo' && args[0] === '-n' && ['find', 'tar', 'chmod', 'sha256sum'].includes(args[1])) {
      tool = args[1]
      params = args.slice(2)
    } else throw new Error('Unexpected archive tool')
    const step = params.includes('-cpzf') ? params[params.indexOf('-cpzf') + 1].split('/').at(-1) : tool
    steps.push(step)
    if (step === evidence.fail) return { status: 1, stdout: evidence.raw, stderr: evidence.raw }
    if (step === evidence.skip) return { status: 0, stdout: '', stderr: '' }
    if (step === evidence.corrupt) fs.writeFileSync(join(backup, step), 'invalid')
    else return spawnSync(tool, params, { encoding: 'utf8', timeout: 60_000 })
    return { status: 0, stdout: '', stderr: '' }
  }
}

function mockLedgerLogs(t, state, inputs, args) {
  const { config } = inputs
  state.admin = 'postgresql://admin:' + randomUUID() + '@postgres/postgres'
  // Keep the mocked rotation inputs and the stopped snapshot identical.
  const password = () => randomBytes(32).toString('hex')
  const database = password()
  const passwordFiles = [
    ['postgres/thunderid-password', database],
    ['thunderid/bootstrap-secrets/DB_CONFIG_PASSWORD', database],
    ['thunderid/secrets/DB_CONFIG_PASSWORD', database],
    ['thunderid/bootstrap-secrets/ADMIN_PASSWORD', password()],
  ]
  for (const name of ['REGISTRAR_PASSWORD', 'SECOND_REGISTRAR_PASSWORD']) {
    const value = password()
    passwordFiles.push(['browser-passwords/' + name, value], ['thunderid/secrets/' + name, value])
  }
  for (const [area, db] of [['admin', 'business'], ['rehearsal', 'business_schema_test']]) {
    for (const role of ['runtime', 'migration']) {
      passwordFiles.push([`breg/${area}/secrets/${role}-database-url`, `postgresql://${db}_${role}:${password()}@postgres:5432/${db}`])
    }
  }
  // Session's database URLs share their password with init-postgres.sh's input.
  for (const role of ['migration', 'runtime']) {
    const value = password()
    passwordFiles.push([`postgres/session-${role}-password`, value],
      [`session/secrets/${role}-database-url`, `postgresql://session_${role}:${value}@postgres:5432/session`])
  }
  state.passwordFiles = new Map(passwordFiles.map(([file, value]) => [join(config, file), value]))
  t.mock.method(fs, 'readdirSync', () => ['connection-ledger'])
  prepareLedgerComparisons(config)
  state.log = { status: 0, stdout: '', stderr: '' }
  inputs.scanLogs = containers => checkLedgerLogs(config, args, state.passwords, containers)
  return passwordFiles
}

async function backupFixture(t, candidate = true) {
  const project = composeArgs[2]
  const rollout = rolloutFixture(t, candidate)
  const { args, scratch, stage } = rollout
  const config = join(scratch, 'input')
  const { state, inputs, run, stopForBackup, restoreConfig, recreate, restoreVolumes, restore, stopRestored }
    = rotationFixture(t, args, scratch)
  const firstScript = state.script
  const passwordFiles = mockLedgerLogs(t, state, inputs, args)
  await run()
  for (const mock of [fs.readFileSync, fs.readdirSync, fs.unlinkSync, fs.writeFileSync]) mock.mock.restore()
  fs.writeFileSync(join(scratch, 'ledger-comparisons'), state.comparisons, { mode: 0o600 })
  for (const dir of ['relay', 'products-relay', 'functions', 'doors/functions']) {
    fs.mkdirSync(join(config, dir), { mode: 0o700, recursive: true })
    fs.writeFileSync(join(config, dir, 'live.sock'), randomUUID())
  }
  for (const [file, contents] of [
    ['session/audit/audit.jsonl', randomUUID()], ['breg/audit/audit.jsonl', randomUUID()],
    [adminInput, state.admin], [ledgerCredential, JSON.stringify(state.credential)],
    ...passwordFiles,
  ]) {
    fs.mkdirSync(dirname(join(config, file)), { recursive: true })
    fs.writeFileSync(join(config, file), contents, { mode: 0o600 })
  }
  await rollout.run()
  if (candidate) {
    fs.writeFileSync(join(scratch, 'host/host.mjs'), randomUUID())
    fs.symlinkSync('host.mjs', join(scratch, 'host/cli'))
  }
  const active = [...args]
  const application = 'd'.repeat(64)
  const volumes = volumeNames.map(name => project + '_' + name)
  const containers = [postgres, provisioner, application]
  const files = active.filter((_, i) => active[i - 1] === '--file').join(',')
  const evidence = {
    containers: containers.map(id => id + ' ' + files).join('\n'),
    logIds: [application, postgres, provisioner],
    mounts: [{ target: join(config, 'session/audit'), source: project, fstype: 'tmpfs' }],
    id: application, host: application + ' true ' + project + ' application ' + JSON.stringify(join(scratch, 'rollout-bundle')),
    volumes: volumeNames.map((name, i) => `2026-01-01T10:00:00Z ${volumes[i]} "${project}" "${name}"`).join('\n'),
    raw: state.original,
  }
  const steps = []
  mockArchives(t, scratch, evidence, steps)
  state.backup = (command, cmd) => {
    if (command === 'findmnt' && isDeepStrictEqual(cmd, ['--list', '--json', '--output', 'TARGET,SOURCE,FSTYPE'])) {
      return { status: 0, stdout: JSON.stringify({ filesystems: evidence.mounts }), stderr: '' }
    }
    if (command !== 'docker' || cmd[0] === 'run') return evidence.archive(command, cmd)
    const reply = (step, stdout, stderr = '', status = 0) => {
      steps.push(step)
      return { status, stdout, stderr }
    }
    const hostFormat = '{{.Id}} {{.State.Running}} {{index .Config.Labels "com.docker.compose.project"}} '
      + '{{index .Config.Labels "com.docker.compose.service"}} {{range .Mounts}}{{if eq .Destination "/run/bundle"}}{{json .Source}}{{end}}{{end}}'
    const volumeFormat = '{{.CreatedAt}} {{.Name}} {{json (index .Labels "com.docker.compose.project")}} '
      + '{{json (index .Labels "com.docker.compose.volume")}}'
    if (isDeepStrictEqual(cmd, [...active, 'ps', '--quiet', 'application'])) return reply('ps', evidence.id)
    if (isDeepStrictEqual(cmd, ['inspect', '--format', hostFormat, evidence.id])) return reply('host', evidence.host)
    if (isDeepStrictEqual(cmd, ['volume', 'ls', '-q', '--filter', 'name=' + project + '_'])) {
      return reply('names', volumes.join('\n'))
    }
    if (isDeepStrictEqual(cmd, ['volume', 'inspect', '--format', volumeFormat, ...volumes])) {
      return reply('volumes', evidence.volumes, evidence.status ? state.original : '', evidence.status)
    }
    if (isDeepStrictEqual(cmd, [...active, '--profile', 'setup', 'ps', '--all', '--quiet'])) {
      return reply('list', evidence.logIds.join('\n'))
    }
    if (isDeepStrictEqual(cmd, ['ps', '--quiet', '--filter', 'label=com.docker.compose.project=' + project])) {
      return reply('running', evidence.running ?? '')
    }
    const change = (step, stdout = '') => evidence.fail === step ? reply(step, stdout, evidence.raw, 1) : reply(step, stdout)
    if (isDeepStrictEqual(cmd, ['ps', '--all', '--no-trunc', '--filter', 'label=com.docker.compose.project=' + project,
      '--format', '{{.ID}} {{.Label "com.docker.compose.project.config_files"}}'])) {
      return change('containers', evidence.containers)
    }
    const create = candidate ? ['create', '--no-build', '--pull', 'never'] : ['create', '--build']
    if (isDeepStrictEqual(cmd, ['rm', ...containers])) return change('remove containers')
    if (isDeepStrictEqual(cmd, ['volume', 'rm', ...volumes])) return change('remove volumes')
    if (isDeepStrictEqual(cmd, [...active, ...create])) {
      if (evidence.skip !== 'create') evidence.volumes = evidence.volumes.replaceAll('10:00:00Z', '10:02:00Z')
      return change('create')
    }
    if (isDeepStrictEqual(cmd, ['logs', evidence.id])) return reply('application', '')
    if (isDeepStrictEqual(cmd, ['logs', postgres])) return reply('postgres', '')
    if (isDeepStrictEqual(cmd, ['logs', provisioner])) {
      return reply('provisioner', evidence.stdout ?? '', evidence.stderr, evidence.logStatus)
    }
    steps.push('unexpected')
    throw new Error(state.original)
  }
  inputs.compose = (...command) => {
    steps.push(isDeepStrictEqual(command, ['stop']) ? 'stop' : 'unexpected')
    if (evidence.stopFailure) throw new Error(state.original)
  }
  const stop = () => stopForBackup(inputs)
  const recover = () => restoreConfig(inputs)
  function replace() {
    stop()
    steps.push('replace')
  }
  return { application, volumes, project, args, env: rollout.env, evidence, state, steps, firstScript, inputs, restore,
    scratch, stage, stop, replace, recover, recreate, restoreVolumes, stopRestored }
}

const stopped = ['ps', 'host', 'volumes', 'containers', 'stop', 'list', 'application', 'postgres', 'provisioner']

test('backup refuses a partial Compose listing that omits a stopped project member', async t => {
  const fixture = await backupFixture(t)
  const { evidence, steps, replace, application } = fixture
  evidence.logIds = [application, provisioner]
  refuses(replace, 'Could not collect all service logs.')
  assert.ok(steps.includes('stop') && steps.includes('list') && !steps.includes('replace') && !evidence.commands.length)
  checkFailedExit(fixture)
})

test('backup verifies the rolled application and all existing project volumes before stopping and scanning', async t => {
  const { stop, application, volumes, steps } = await backupFixture(t)
  assert.ok(isDeepStrictEqual(stop(), { application, volumes }))
  assert.deepEqual(steps.slice(0, stopped.length), stopped)
  assert.deepEqual(steps.filter(step => step.endsWith('.tgz')), archiveNames)
})

function member(archive, ...paths) {
  const result = spawnSync('tar', ['-xOzf', archive, '--', ...paths], { timeout: 60_000 })
  assert.ok(result.status === 0 && !result.stderr.length)
  return result.stdout
}

for (const candidate of [false, true]) {
  test(`one stopped ${candidate ? 'candidate' : 'local'} backup keeps the active inputs and journal private`, async t => {
    const { stop, scratch, volumes, evidence, steps } = await backupFixture(t, candidate)
    stop()
    const backup = join(scratch, 'backup')
    assert.deepEqual(steps.slice(0, stopped.length), stopped)
    assert.equal(fs.statSync(backup).mode & 0o777, 0o700)
    assert.deepEqual(fs.readdirSync(backup).sort(), [...archiveNames].sort())
    for (const file of archiveNames) assert.equal(fs.statSync(join(backup, file)).mode & 0o777, 0o600)
    const docker = evidence.commands.filter(([tool]) => tool === 'docker')
    assert.ok(isDeepStrictEqual(docker, volumes.map((volume, i) => [
      'docker', 'run', '--rm', '--pull', 'never', '--network', 'none', '--volume', volume + ':/from:ro',
      '--volume', backup + ':/to', archiveImage, 'tar', '-C', '/from', '--numeric-owner', '-cpzf', '/to/' + archiveNames[i], '.',
    ])))
    for (const name of volumeNames) {
      assert.ok(member(join(backup, name + '.tgz'), './data').equals(fs.readFileSync(join(scratch, name, 'data'))))
    }
    const hostTars = evidence.commands.filter(args => args[0] === 'sudo' && args.includes('-cpzf'))
    assert.equal(hostTars.length, 2)
    assert.ok(hostTars.every(args => args.includes('--dereference') && args.includes('--numeric-owner')))
    const configArchive = join(backup, 'reference-config.tgz')
    const listing = spawnSync('tar', ['-tzf', configArchive], { encoding: 'utf8', timeout: 60_000 })
    assert.ok(listing.status === 0 && !listing.stderr)
    const members = listing.stdout.split('\n')
    for (const dir of ['relay', 'products-relay', 'functions', 'doors/functions']) {
      assert.ok(members.includes('./' + dir + '/') && !members.includes('./' + dir + '/live.sock'))
    }
    for (const path of ['session/audit/audit.jsonl', 'breg/audit/audit.jsonl', ...connectionInputs]) {
      assert.ok(member(configArchive, './' + path).equals(fs.readFileSync(join(scratch, 'input', path))))
    }
    const outside = join(backup, 'outside-inputs.tgz')
    const paths = ['rollout-bundle/manifest.json', 'artifacts/bregctl', 'artifacts/registry-session', 'reference.env',
      ...candidate ? [] : ['artifacts/breg']]
    for (const path of paths) {
      const file = join(scratch, path)
      assert.ok(member(outside, file.slice(1)).equals(fs.readFileSync(file)))
    }
    if (candidate) {
      // GNU tar stores one copy of the bytes and one hard link in either order.
      const host = join(scratch, 'host/host.mjs')
      assert.ok(member(outside, host.slice(1), join(scratch, 'host/cli').slice(1)).equals(fs.readFileSync(host)))
    }
    const roots = ['rollout-bundle', 'artifacts', 'reference.env', ...candidate ? ['host'] : []]
    assert.ok(isDeepStrictEqual(hostTars[1].slice(hostTars[1].indexOf(outside) + 1), roots.map(path => join(scratch, path).slice(1))))
  })
}

for (const [failure, file] of [
  ...archiveNames.map(name => ['fail', name]), ['fail', 'chmod'], ['skip', 'issuer-secrets.tgz'],
  ['skip', 'sha256sum'], ['corrupt', 'postgres-data.tgz'], ['corrupt', 'reference-config.tgz'], ['corrupt', 'outside-inputs.tgz'],
]) {
  test(`backup blocks replacement without exposing output for ${file} (${failure})`, async t => {
    const { replace, evidence, steps, scratch } = await backupFixture(t)
    evidence[failure] = file
    refuses(replace, 'Could not archive the stopped ledger fixture.')
    assert.deepEqual(steps.slice(0, stopped.length), stopped)
    assert.ok(steps.includes(file) && !steps.includes('unexpected') && !steps.includes('replace'))
    assert.ok(fs.existsSync(join(scratch, 'input/session/audit/audit.jsonl')))
  })
}

for (const path of ['backup', 'artifacts/linked', 'input/nested', 'host/linked', 'rollout-bundle/linked']) {
  test('backup never follows a link to the caller stage at ' + path, async t => {
    const { stop, scratch, stage, steps } = await backupFixture(t)
    const original = fs.readdirSync(stage)
    fs.symlinkSync(stage, join(scratch, path))
    refuses(stop, 'Could not archive the stopped ledger fixture.')
    assert.ok(!steps.some(step => step.endsWith('.tgz') || step === 'unexpected'))
    assert.ok(isDeepStrictEqual(fs.readdirSync(stage), original))
  })
}

for (const path of ['artifacts/bregctl', 'host/host.mjs', 'rollout-bundle/manifest.json', 'reference.env',
  'input/session/audit/audit.jsonl', 'input/breg/audit/audit.jsonl', 'input/connections.compose.json',
  'input/connections.yaml', 'input/trust/postgres-ca.pem', 'input/doors/functions']) {
  test('backup requires ' + path + ' from the stopped fixture', async t => {
    const { stop, scratch } = await backupFixture(t)
    fs.renameSync(join(scratch, path), join(scratch, 'withheld'))
    refuses(stop, 'Could not archive the stopped ledger fixture.')
  })
}

test('a successful chmod that leaves group-readable archives cannot release the backup', async t => {
  const { stop, evidence } = await backupFixture(t)
  const archive = evidence.archive
  evidence.archive = (command, args) => {
    if (args[1] === 'chmod') for (const file of args.slice(3)) fs.chmodSync(file, 0o640)
    else return archive(command, args)
    return { status: 0, stdout: '', stderr: '' }
  }
  refuses(stop, 'Could not archive the stopped ledger fixture.')
})

test('foreign, missing or partial inspection evidence never reaches stop or a mount', async t => {
  const { stop, project, args, evidence, state, steps } = await backupFixture(t)
  const original = { ...evidence }
  const other = 'reference-breg-fedcba9876543210'
  const lines = original.volumes.split('\n')
  const failure = 'Could not verify the ledger backup resources.'
  for (const change of [
    { id: '' }, { id: original.id.slice(0, 12) }, { id: original.id + '\n' + original.id },
    { id: state.replacement, host: original.host.replace(original.id, state.replacement) },
    { host: original.host.replace(original.id, applicationContainer) },
    { host: original.host.replace(project, other) }, { host: original.host.replace('application', 'postgres') },
    { host: original.host.replace('true', 'false') }, { host: original.host.replace('/rollout-bundle', '/bundle') },
    { status: 1 }, { volumes: '' }, { volumes: lines.slice(0, 2).join('\n') },
    { volumes: [...lines, lines[0]].join('\n') }, { volumes: [lines[0], lines[1], lines[1]].join('\n') },
    { volumes: original.volumes.replace(project, other) }, { volumes: original.volumes.replace('"' + project, '"' + other) },
    { volumes: original.volumes.replace('"issuer-certs"', '"issuer-secrets"') },
    { volumes: original.volumes.replace('"issuer-secrets"', '""') },
    { volumes: original.volumes.replace('"issuer-secrets"', '"issuer-secrets "') },
  ]) {
    Object.assign(evidence, original, { status: 0 }, change)
    refuses(stop, failure)
  }
  Object.assign(evidence, original)
  args[8] = '/recipe/compose.local.yaml'
  refuses(stop, failure)
  args[8] = '/release/scripts/candidate-host.compose.yaml'
  args[4] = other
  refuses(stop, failure)
  assert.ok(steps.every(step => ['ps', 'host', 'volumes'].includes(step)))
})

test('a project member from another overlay blocks even the initial stop', async t => {
  const { stop, scratch, evidence, steps } = await backupFixture(t)
  evidence.containers = evidence.containers.replace(scratch, '/another')
  refuses(stop, 'Could not verify the ledger backup resources.')
  assert.ok(steps.includes('containers') && !steps.includes('stop'))
})

test('a successful stop that leaves a project container running cannot release a snapshot', async t => {
  const { stop, evidence, steps, application } = await backupFixture(t)
  evidence.running = application
  refuses(stop, 'Could not stop the ledger fixture.')
  assert.deepEqual(steps, [...stopped, 'running'])
})

test('shutdown scans both streams with prior and rotated passwords even when stop fails', async t => {
  const { replace, state, evidence, steps } = await backupFixture(t)
  for (const stopFailure of [false, true]) {
    evidence.stopFailure = stopFailure
    for (const value of [state.original, state.rotated]) {
      for (const stream of ['stdout', 'stderr']) {
        evidence[stream] = value
        refuses(replace, stopFailure ? 'Could not stop the ledger fixture.' : 'A database credential appears in a service log.')
        assert.deepEqual(steps.splice(0), stopped)
        evidence[stream] = ''
      }
    }
    evidence.logStatus = 1
    refuses(replace, stopFailure ? 'Could not stop the ledger fixture.' : 'Could not collect all service logs.')
    assert.deepEqual(steps.splice(0), stopped)
    evidence.logStatus = 0
  }
})

// Simulate the mount by parking its files outside the input tree on unmount.
// The unprivileged tar above still reads and restores the actual test bytes.
async function journalFixture(t, candidate = true) {
  const fixture = await backupFixture(t, candidate)
  const { project, scratch, steps, evidence } = fixture
  const config = join(scratch, 'input')
  const journal = join(config, 'session/audit')
  const original = join(scratch, 'stopped/input')
  const owner = `uid=${process.getuid()},gid=${process.getgid()}`
  const mount = ['-n', 'mount', '-t', 'tmpfs', '-o', 'size=512k,mode=0700,' + owner + ',nosuid,nodev,noexec', project, journal]
  const [mounted] = evidence.mounts
  fs.chmodSync(journal, 0o700)
  fs.writeFileSync(join(journal, 'audit.jsonl.seq'), randomUUID(), { mode: 0o600 })
  const archive = evidence.archive
  const fail = { status: 1, stdout: evidence.raw, stderr: evidence.raw }
  const ok = { status: 0, stdout: '', stderr: '' }
  evidence.archive = (command, args) => {
    if (command === 'sudo' && isDeepStrictEqual(args, ['-n', 'umount', journal])) {
      steps.push('unmount')
      if (evidence.fail === 'unmount') return fail
      if (evidence.skip !== 'unmount') {
        evidence.mounts = []
        fs.renameSync(journal, join(scratch, 'old-tmpfs'))
        fs.mkdirSync(journal)
      }
      return ok
    }
    if (command === 'sudo' && isDeepStrictEqual(args, mount)) {
      steps.push('mount')
      if (evidence.fail === 'mount' || fs.readdirSync(journal).length) return fail
      if (evidence.skip !== 'mount') evidence.mounts = [mounted]
      if (evidence.stale) fs.writeFileSync(join(journal, 'unexpected'), evidence.raw)
      return ok
    }
    if (args.includes('-xpzf') && args.includes(join(scratch, 'backup/outside-inputs.tgz'))) {
      steps.push('outside')
      const target = args[args.indexOf('-C') + 1]
      if (!target.startsWith(scratch + '/') || fs.realpathSync(target) !== target || fs.readdirSync(target).length
        || !args.includes('--numeric-owner') || !args.includes('--strip-components=' + scratch.slice(1).split('/').length)) {
        return fail
      }
      if (evidence.fail === 'outside') return fail
      if (evidence.skip === 'outside') return ok
      const result = archive(command, args)
      evidence.changeOutside?.(target)
      return result
    }
    if (args.includes('-xpzf')) {
      steps.push('extract')
      if (evidence.fail === 'extract' || !evidence.mounts.length) return fail
      if (evidence.skip === 'extract') return ok
      const result = archive(command, args)
      if (evidence.corrupt === 'journal') fs.appendFileSync(join(journal, 'audit.jsonl'), evidence.raw)
      evidence.changeConfig?.(config)
      return result
    }
    return archive(command, args)
  }
  const rename = fs.renameSync
  t.mock.method(fs, 'renameSync', (from, to) => {
    if (evidence.fail === 'install environment' && to === join(scratch, 'reference.env')) throw new Error(evidence.raw)
    if (from !== config) return rename(from, to)
    steps.push('move')
    if (evidence.mounts.length || to !== original) throw new Error(evidence.raw)
    rename(from, to)
    if (evidence.fail === 'move') throw new Error(evidence.raw)
  })
  return { ...fixture, original, config, journal }
}

for (const candidate of [false, true]) {
  test(`recovery displaces and restores only the private ${candidate ? 'candidate' : 'local'} rollout inputs`, async t => {
    const { recover, scratch, stage, steps, args } = await journalFixture(t, candidate)
    const active = [...args]
    const paths = ['rollout-bundle', 'rollout-bundle/manifest.json', 'artifacts', 'artifacts/registry-session',
      'artifacts/bregctl', 'reference.env', ...candidate ? ['host', 'host/host.mjs', 'host/cli'] : ['artifacts/breg']]
    const snapshot = root => paths.map(path => {
      const file = join(root, path)
      const info = fs.statSync(file)
      return [info.mode, info.uid, info.gid, info.isFile() && fs.readFileSync(file)]
    })
    const before = snapshot(scratch)
    const original = paths.map(path => fs.lstatSync(join(scratch, path)).ino)
    const caller = fs.readFileSync(join(stage, 'bregctl'))
    recover()
    assert.ok(steps.includes('outside'))
    assert.ok(isDeepStrictEqual(snapshot(scratch), before))
    assert.ok(isDeepStrictEqual(snapshot(join(scratch, 'stopped')), before))
    for (const [i, path] of paths.entries()) {
      assert.equal(fs.lstatSync(join(scratch, 'stopped', path)).ino, original[i])
      assert.notEqual(fs.lstatSync(join(scratch, path)).ino, original[i])
      assert.ok(!fs.lstatSync(join(scratch, path)).isSymbolicLink())
    }
    assert.ok(isDeepStrictEqual(args, active) && args[2] === join(scratch, 'reference.env'))
    assert.ok(fs.lstatSync(join(stage, 'bregctl')).isSymbolicLink() && fs.readFileSync(join(stage, 'bregctl')).equals(caller))
    assert.ok(fs.existsSync(join(scratch, 'bundle')))
  })
}

test('recovery cannot substitute a caller stage, a different manifest or an inherited Compose input', async t => {
  const { recover, scratch, stage, env, steps } = await journalFixture(t)
  const file = join(scratch, 'reference.env')
  const original = fs.readFileSync(file, 'utf8')
  const manifest = join(scratch, 'rollout-bundle/manifest.json')
  const contents = fs.readFileSync(manifest)
  const failure = 'Could not restore the stopped ledger configuration.'
  fs.writeFileSync(file, original.replace(join(scratch, 'artifacts'), stage))
  refuses(recover, failure)
  fs.writeFileSync(file, original)
  fs.appendFileSync(manifest, ' ')
  refuses(recover, failure)
  fs.writeFileSync(manifest, contents)
  env.REFERENCE_ARTIFACTS = stage
  refuses(recover, failure)
  assert.deepEqual(steps, [])
})

for (const problem of ['extra member', 'missing member', 'changed bytes', 'changed owner', 'linked root', 'linked archive']) {
  test('outside recovery blocks extraction after backup with ' + problem, async t => {
    const { recover, scratch, evidence, steps, stage } = await journalFixture(t)
    const archive = evidence.archive
    const file = join(scratch, 'backup/outside-inputs.tgz')
    let changed = false
    evidence.archive = (command, args) => {
      const result = archive(command, args)
      if (!changed && args.includes('-tzf') && args.includes(file)) {
        changed = true
        if (problem === 'linked root') {
          fs.renameSync(join(scratch, 'artifacts'), join(scratch, 'old'))
          fs.symlinkSync(stage, join(scratch, 'artifacts'))
        } else if (problem === 'linked archive') {
          fs.renameSync(file, join(scratch, 'old'))
          fs.symlinkSync(join(scratch, 'old'), file)
        } else {
          const names = ['rollout-bundle', 'artifacts', 'reference.env', 'host']
          if (problem === 'extra member') names.push('bundle')
          if (problem === 'missing member') names.pop()
          const options = []
          if (problem === 'changed owner') options.push('--owner=' + (process.getuid() + 1))
          if (problem === 'changed bytes') {
            fs.writeFileSync(join(scratch, 'substitute'), randomUUID(), { mode: 0o600 })
            names[2] = 'substitute'
            options.push('--transform=s|/substitute$|/reference.env|')
          }
          const replacement = spawnSync('tar', ['-C', '/', '--dereference', '--numeric-owner', ...options, '-cpzf', file,
            ...names.map(name => join(scratch, name).slice(1))], { timeout: 60_000 })
          changed = replacement.status === 0 && !replacement.stderr.length
        }
      }
      return result
    }
    refuses(recover, 'Could not restore the stopped ledger configuration.')
    assert.ok(changed && !steps.includes('outside') && !steps.includes('unmount'))
  })
}

for (const problem of ['failed', 'skipped', 'missing executable', 'changed environment', 'changed mode', 'changed host',
  'extra host file', 'linked executable', 'changed directory owner']) {
  test('outside recovery refuses ' + problem + ' without replacing the private inputs', async t => {
    const { recover, scratch, evidence, steps, stage } = await journalFixture(t)
    const file = join(scratch, 'reference.env')
    const original = fs.lstatSync(file)
    if (problem === 'failed') evidence.fail = 'outside'
    if (problem === 'skipped') evidence.skip = 'outside'
    evidence.changeOutside = root => {
      if (problem === 'missing executable' || problem === 'linked executable') {
        fs.renameSync(join(root, 'artifacts/bregctl'), join(scratch, 'withheld'))
        if (problem === 'linked executable') fs.symlinkSync(join(stage, 'bregctl'), join(root, 'artifacts/bregctl'))
      }
      if (problem === 'changed environment') fs.appendFileSync(join(root, 'reference.env'), evidence.raw)
      if (problem === 'changed mode') fs.chmodSync(join(root, 'artifacts/registry-session'), 0o600)
      if (problem === 'changed host') fs.writeFileSync(join(root, 'host/host.mjs'), randomUUID())
      if (problem === 'extra host file') fs.writeFileSync(join(root, 'host/extra'), randomUUID())
      if (problem === 'changed directory owner') evidence.foreignDirectory = join(root, 'artifacts')
    }
    refuses(recover, 'Could not restore the stopped ledger configuration.')
    assert.ok(steps.includes('outside'))
    assert.equal(fs.lstatSync(file).ino, original.ino)
  })
}

test('an interrupted outside replacement retains all originals and the active cleanup overlay', async t => {
  const { recover, scratch, config, steps, evidence } = await journalFixture(t)
  const file = join(scratch, 'reference.env')
  const env = fs.readFileSync(file)
  evidence.fail = 'install environment'
  refuses(recover, 'Could not restore the stopped ledger configuration.')
  assert.ok(!steps.includes('unmount') && fs.existsSync(join(config, 'connections.compose.json')))
  assert.ok(fs.readFileSync(join(scratch, 'stopped/reference.env')).equals(env))
  assert.ok(fs.existsSync(join(scratch, 'stopped/artifacts/bregctl')) && fs.existsSync(join(scratch, 'host/host.mjs')))
})

test('only a verified stopped snapshot replaces the journal with a fresh private tmpfs at the original path', async t => {
  const { recover, config, journal, original, scratch, steps, application, volumes, state } = await journalFixture(t)
  const snapshot = () => ['session/audit/audit.jsonl', 'session/audit/audit.jsonl.seq', ...connectionInputs].map(file => {
    const path = join(config, file)
    const { mode, uid, gid } = fs.lstatSync(path)
    return [mode, uid, gid, fs.readFileSync(path)]
  })
  const before = snapshot()
  assert.ok(isDeepStrictEqual(recover(), { application, volumes }))
  assert.ok(isDeepStrictEqual(snapshot(), before))
  assert.ok(fs.readFileSync(join(config, ledgerCredential), 'utf8') === JSON.stringify({ user: role, password: state.rotated }))
  for (const file of [ledgerCredential, adminInput]) assert.equal(fs.statSync(join(config, file)).mode & 0o777, 0o600)
  assert.equal(fs.statSync(journal).mode & 0o777, 0o700)
  assert.notEqual(fs.statSync(journal).ino, fs.statSync(join(scratch, 'old-tmpfs')).ino)
  assert.ok(fs.existsSync(join(original, 'connections.compose.json')))
  assert.deepEqual(steps.filter(s => ['unmount', 'move', 'mount', 'extract'].includes(s)), ['unmount', 'move', 'mount', 'extract'])
  assert.ok(steps.indexOf('unmount') > steps.indexOf('chmod'))
})

test('a matching archive and extraction cannot replace the rotated credential with the original', async t => {
  const { recover, config, evidence, state, steps } = await journalFixture(t)
  const archive = evidence.archive
  evidence.archive = (command, args) => {
    if (args.includes('-cpzf') && args.includes('--exclude')) {
      fs.writeFileSync(join(config, ledgerCredential), JSON.stringify({ user: role, password: state.original }))
    }
    return archive(command, args)
  }
  refuses(recover, 'Could not restore the stopped ledger configuration.')
  assert.ok(steps.includes('extract') && !steps.includes('unexpected'))
})

for (const file of connectionInputs) {
  test('recovery refuses a different rollout input before backup at ' + file, async t => {
    const { recover, config, state, steps } = await journalFixture(t)
    const path = join(config, file)
    if (file === ledgerCredential) fs.writeFileSync(path, JSON.stringify({ user: role, password: state.original }))
    else fs.appendFileSync(path, ' ')
    refuses(recover, 'Could not restore the stopped ledger configuration.')
    assert.ok(!steps.length)
  })

  for (const problem of ['missing', 'changed']) {
    test(`recovery refuses a ${problem} restored input at ${file} without exposing values`, async t => {
      const { recover, evidence, scratch, steps } = await journalFixture(t)
      evidence.changeConfig = root => {
        const path = join(root, file)
        if (problem === 'missing') fs.renameSync(path, join(scratch, 'withheld'))
        else fs.appendFileSync(path, evidence.raw)
      }
      refuses(recover, 'Could not restore the stopped ledger configuration.')
      assert.deepEqual(steps.slice(0, stopped.length), stopped)
      assert.ok(steps.includes('extract') && !steps.includes('unexpected'))
    })
  }
}

for (const file of [ledgerCredential, adminInput]) {
  test('recovery refuses a group-readable restored secret at ' + file, async t => {
    const { recover, evidence, steps } = await journalFixture(t)
    evidence.changeConfig = root => fs.chmodSync(join(root, file), 0o640)
    refuses(recover, 'Could not restore the stopped ledger configuration.')
    assert.ok(steps.includes('extract') && !steps.includes('unexpected'))
  })
}

for (const [failure, step] of [
  ['failed', 'unmount'], ['ineffective', 'unmount'], ['interrupted', 'move'], ['failed', 'mount'], ['ineffective', 'mount'],
  ['failed', 'extract'], ['ineffective', 'extract'],
]) {
  test(`a recovery with the ${step} step ${failure} keeps the original inputs for exit`, async t => {
    const { recover, steps, evidence, original, config, scratch } = await journalFixture(t)
    evidence[failure === 'ineffective' ? 'skip' : 'fail'] = step
    refuses(recover, 'Could not restore the stopped ledger configuration.')
    assert.ok(steps.includes(step))
    assert.equal(steps.includes('move'), step !== 'unmount')
    assert.equal(steps.includes('extract'), step === 'extract')
    assert.ok(fs.existsSync(join(step === 'unmount' ? config : original, 'connections.compose.json')))
    assert.ok(fs.existsSync(join(scratch, 'backup/reference-config.tgz')))
    assert.equal(evidence.mounts.length, ['unmount', 'extract'].includes(step) ? 1 : 0)
  })
}

test('a nonempty replacement mount blocks extraction without touching its contents', async t => {
  const { recover, journal, steps, evidence } = await journalFixture(t)
  evidence.stale = true
  refuses(recover, 'Could not restore the stopped ledger configuration.')
  assert.ok(!steps.includes('extract'))
  assert.ok(fs.readFileSync(join(journal, 'unexpected'), 'utf8') === evidence.raw)
})

test('an extraction reporting success with different journal bytes fails privately', async t => {
  const { recover, evidence, steps } = await journalFixture(t)
  evidence.corrupt = 'journal'
  refuses(recover, 'Could not restore the stopped ledger configuration.')
  assert.ok(steps.includes('extract'))
})

for (const path of ['input/session/audit', 'input/relay', 'rollout-bundle/manifest.json', 'artifacts/bregctl',
  'reference.env', 'host/host.mjs']) {
  test('recovery refuses an unexpected mount before traversal or backup at ' + path, async t => {
    const { recover, steps, evidence, journal, scratch } = await journalFixture(t)
    if (path === 'input/session/audit') evidence.mounts[0].source = 'another-project'
    else evidence.mounts.push({ target: join(scratch, path), source: 'other', fstype: 'tmpfs' })
    refuses(recover, 'Could not restore the stopped ledger configuration.')
    assert.equal(evidence.commands.length, 0)
    assert.ok(!fs.existsSync(join(scratch, 'backup')))
    assert.ok(!steps.includes('unmount') && !steps.includes('move'))
    assert.ok(fs.existsSync(join(journal, 'audit.jsonl')))
  })
}

for (const problem of ['existing destination', 'failed archive']) {
  test('recovery leaves the mounted input alone with ' + problem, async t => {
    const { recover, steps, evidence, journal, original } = await journalFixture(t)
    if (problem === 'existing destination') fs.mkdirSync(original, { recursive: true })
    if (problem === 'failed archive') evidence.corrupt = 'outside-inputs.tgz'
    refuses(recover, problem === 'failed archive' ? 'Could not archive the stopped ledger fixture.'
      : 'Could not restore the stopped ledger configuration.')
    assert.ok(!steps.includes('unmount') && !steps.includes('move'))
    assert.ok(fs.existsSync(join(journal, 'audit.jsonl')))
  })
}

const volumeFailure = 'Could not restore the stopped ledger volumes.'
const recreateFailure = 'Could not recreate the stopped ledger fixture.'

async function recoveryFixture(t, candidate) {
  const fixture = await journalFixture(t, candidate)
  const { volumes, evidence, scratch, steps } = fixture
  const backup = join(scratch, 'backup')
  const targets = volumeNames.map(name => fs.mkdtempSync(join(scratch, name + '-')))
  const archive = evidence.archive
  evidence.archive = (command, args) => {
    if (command !== 'docker' || args.includes('-cpzf')) return archive(command, args)
    const run = ['run', '--rm', '--pull', 'never', '--network', 'none', '--volume']
    for (const [i, volume] of volumes.entries()) {
      const target = targets[i]
      const name = volumeNames[i]
      const find = ['-mindepth', '1', '-printf', 'x', '-quit']
      if (isDeepStrictEqual(args, [...run, volume + ':/to:ro', archiveImage, 'find', '/to', ...find])) {
        steps.push('empty ' + name)
        return spawnSync('find', [target, ...find], { encoding: 'utf8', timeout: 60_000 })
      }
      for (const flag of ['-xpzf', '-dzf']) {
        const mount = volume + (flag === '-xpzf' ? ':/to' : ':/to:ro')
        if (!isDeepStrictEqual(args, [...run, mount, '--volume', backup + ':/from:ro', archiveImage,
          'tar', '-C', '/to', '--numeric-owner', flag, '/from/' + archiveNames[i]])) continue
        const step = (flag === '-xpzf' ? 'extract ' : 'compare ') + name
        steps.push(step)
        if (evidence.fail === step) return { status: 1, stdout: evidence.raw, stderr: evidence.raw }
        if (evidence.skip === step) return { status: 0, stdout: '', stderr: '' }
        return spawnSync('tar', ['-C', target, '--numeric-owner', flag, join(backup, archiveNames[i])],
          { encoding: 'utf8', timeout: 60_000 })
      }
    }
    steps.push('unexpected')
    throw new Error(evidence.raw)
  }
  return { ...fixture, backup, targets }
}

async function recoveredFixture(t, candidate = false) {
  const fixture = await recoveryFixture(t, candidate)
  fixture.recover()
  fixture.steps.length = 0
  return fixture
}

const emptySteps = volumeNames.map(name => 'empty ' + name)

async function volumeFixture(t) {
  const fixture = await recoveredFixture(t)
  fixture.recreate()
  fixture.steps.length = 0
  return fixture
}

test('fresh timestamps alone cannot authorize volume recovery without runner recreation', async t => {
  const { restoreVolumes, targets, steps, evidence } = await recoveredFixture(t)
  evidence.volumes = evidence.volumes.replaceAll('10:00:00Z', '10:02:00Z')
  refuses(restoreVolumes, volumeFailure)
  assert.deepEqual(steps, [])
  assert.ok(targets.every(path => !fs.readdirSync(path).length))
})

const replacement = ['remove containers', 'remove volumes', 'create']

for (const candidate of [false, true]) {
  test(`recreate the stopped ${candidate ? 'candidate' : 'local'} project before recovering its volumes`, async t => {
    const { recreate, restoreVolumes, steps, backup, args } = await recoveredFixture(t, candidate)
    const active = [...args]
    const snapshot = () => archiveNames.map(name => fs.readFileSync(join(backup, name)))
    const original = snapshot()
    recreate()
    assert.deepEqual(steps.filter(step => !['tar', 'find'].includes(step)), [
      'sha256sum', 'running', 'containers', 'volumes', ...replacement, 'volumes',
    ])
    restoreVolumes()
    assert.ok(steps.indexOf('create') < steps.indexOf(emptySteps[0]) && !steps.includes('unexpected'))
    assert.ok(isDeepStrictEqual(snapshot(), original) && isDeepStrictEqual(args, active))
  })
}

test('recreation requires the original project, overlay order, stopped containers and volume identities', async t => {
  const { recreate, evidence, args, steps, application, scratch } = await recoveredFixture(t)
  const { containers, volumes } = evidence
  const active = [...args]
  args[4] = 'reference-breg-fedcba9876543210'
  refuses(recreate, recreateFailure)
  args[4] = active[4]
  args[10] = active[12]
  args[12] = active[10]
  refuses(recreate, recreateFailure)
  args.splice(0, args.length, ...active)
  for (const change of [
    { running: postgres },
    { containers: containers.replace(application, 'f'.repeat(64)) },
    { containers: containers.replace(scratch, '/another') },
    { volumes: volumes.replace('10:00:00Z', '10:01:00Z') },
    { volumes: volumes.replace('"issuer-certs"', '"issuer-secrets"') },
    { volumes: volumes.replace('"' + active[4], '"another') },
  ]) {
    Object.assign(evidence, { containers, volumes, running: '' }, change)
    refuses(recreate, recreateFailure)
  }
  assert.ok(steps.every(step => ['sha256sum', 'tar', 'find', 'running', 'containers', 'volumes'].includes(step)))
})

// Run both the door command and EXIT. The child can stop between displacing
// the original input and restoring any of its files, including the overlay.
function interruptedProof(t, { displaced, mount, status, busy, outside, output }) {
  const scratch = fs.mkdtempSync(join(tmpdir(), 'ledger trap-'))
  t.after(() => fs.rmSync(scratch, { recursive: true }))
  const input = join(scratch, 'input')
  const original = join(scratch, 'stopped/input')
  const source = displaced ? original : input
  fs.mkdirSync(source, { recursive: true })
  fs.writeFileSync(join(source, 'connections.compose.json'), '{}')
  if (outside) {
    // The rollout env may be parked with the originals when the child exits.
    fs.mkdirSync(join(scratch, 'stopped/artifacts'), { recursive: true })
    fs.writeFileSync(join(scratch, 'stopped/reference.env'), randomUUID(), { mode: 0o600 })
  }
  const overlays = ['base', 'candidate', 'browser', 'timed', join(input, 'connections.compose.json')]
  const result = runExit({ scratch, source, mount, status, busy, overlays, project: 'proof', output })
  const files = 'compose --env-file /dev/null --project-name proof --file base --file candidate --file browser --file timed --file '
    + join(source, 'connections.compose.json')
  assert.ok(result.stderr.includes(`scan ${source} ${files}\ndown ${files} --profile setup down --volumes --remove-orphans\n`))
  assert.equal(result.stdout, '')
  assert.equal(result.stderr.includes('unmount ' + join(input, 'session/audit')), mount === 'proof')
  assert.equal(fs.existsSync(join(scratch, 'receipt')), result.status === 0)
  return result
}

function runExit({ scratch, source, mount, status, busy, overlays, project, evidence, diagnostic, interrupt,
  output = '{"doors":"proved"}' }) {
  // Run the real teardown guard with only the shell's synthetic Docker available.
  fs.writeFileSync(join(scratch, 'docker'), '#!/usr/bin/env bash\nset -euo pipefail\ndocker "$@"\n', { mode: 0o700 })
  if (!fs.existsSync(join(scratch, 'bash'))) fs.symlinkSync('/bin/bash', join(scratch, 'bash'))
  const cleanupEnd = runner.indexOf("\nprintf 'Reference project ")
  assert.ok(cleanupEnd > runner.indexOf('trap cleanup EXIT'))
  const cleanup = runner.slice(runner.indexOf('cleanup() {'), cleanupEnd)
  const setup = runner.slice(runner.indexOf('  journal_size='), runner.indexOf('\nfi\nca='))
  const compose = runner.slice(runner.indexOf('compose=(docker compose'), runner.indexOf('\ndone\nif [[ "$profile" == breg ]]')) + '\ndone'
  const arm = runner.indexOf('# No Compose resources exist')
  assert.ok(arm >= 0)
  const startup = runner.slice(arm, runner.indexOf('if "$claim"; then', arm))
  const start = runner.indexOf('REFERENCE_JOURNAL_PROOF=')
  const command = runner.slice(start, runner.indexOf('if "$candidate"; then', start))
  const script = [
    'phase() { :; }',
    runner.slice(runner.indexOf('refuse() {'), runner.indexOf('phase() {')),
    'jq() { /usr/bin/jq "$@"; }',
    'stop_browser_edge() { :; }',
    // Signal only this disposable shell, during preview cleanup or before receipt publication.
    'interrupt() { printf "TERM\\n" >&3; kill -TERM "$$" || exit 99; }',
    interrupt === 'preview' ? 'bash() { interrupt; }' : 'bash() { :; }',
    'stat() { /usr/bin/stat "$@"; }',
    'rm() { [[ $# == 2 && "$1" == -- && "$2" == "$scratch/ledger-comparisons" ]] && /bin/rm "$@"; }',
    'findmnt() { [[ "$*" == "-rn -M $REFERENCE_CONFIG/session/audit -o FSTYPE,SOURCE" && "$mount" != absent ]] || return 1; printf "tmpfs %s\\n" "$mount"; }',
    'sudo() {',
    '  if [[ "$2" == mount ]]; then',
    '    [[ "$*" == "-n mount -t tmpfs -o size=512k,mode=0700,uid=1,gid=1,nosuid,nodev,noexec $project $REFERENCE_CONFIG/session/audit" ]]',
    '  elif [[ "$2" == umount ]]; then printf "unmount %s\\n" "$3" >&2; [[ "$busy" == false ]]; fi',
    '}',
    interrupt === 'finalize' ? 'python3() { interrupt; }' : 'python3() { printf "finalize\\n" >&2; }',
    // Record teardown attempts even when the runner captures both streams.
    'exec 4>&2',
    'docker() {',
    '  case "$* " in',
    '    "compose "*" ps --all --quiet "*) printf "%s\\n" "$ids" ;;',
    '    "logs $ids "*) printf "%s\\n" "$(<"$scratch/service.log")" >&2 ;;',
    '    "compose "*" down "*)',
    '      printf "down %s\\n" "$*" >&4; printf "down\\n" >&3',
    '      if [[ "$listing" == down ]]; then printf "%s\\n" "$diagnostic" >&2; return 2; fi',
    '      members= ids= names= ;;',
    '    "rm "*|"container rm "*|"volume rm "*) printf "%s\\n" "$*" >&3 ;;',
    '    "ps "*)',
    '      if [[ "$listing" == failed ]]; then printf "%s\\n" "$diagnostic" >&2; return 2; fi',
    '      if [[ "$*" == *"config_files"* ]]; then printf "%s" "$members"; else printf "%s" "$ids"; fi ;;',
    '    "volume inspect "*) printf "%s" "$inspected"; if [[ "$listing" == inspect ]]; then printf "%s\\n" "$diagnostic" >&2; return 2; fi ;;',
    '    "volume ls "*) printf "%s" "$names"; if [[ "$listing" == volumes ]]; then printf "%s\\n" "$diagnostic" >&2; return 2; fi ;;',
    '  esac',
    '}',
    'export -f docker',
    'node() {',
    '  if [[ "$1" == /recipe/tests/door-proof.mjs ]]; then printf "%s" "$output"; return "$result"; fi',
    // In an EXIT trap, a bare return can reuse the status that triggered cleanup.
    '  if [[ "$1" == /recipe/tests/provided-ledger.mjs ]]; then shift; PATH="$scratch" "$node_bin" "$guard" "$@"; return "$?"; fi',
    '  [[ "$1" == /recipe/tests/ledger-logs.mjs ]] || exit 99',
    '  shift; printf "scan %s\\n" "$*" >&2',
    '  if [[ -f "$scratch/service.log" ]]; then PATH="$scratch" "$node_bin" "$scanner" "$@"; fi',
    '}',
    'recipe=/recipe RSTACK_DEV_STATE_DIR=/dev/null REFERENCE_CONFIG="$scratch/input"',
    'REGISTRY_FUNCTIONS_BUNDLE=/bundle REGISTRY_FUNCTIONS_BUNDLE_SHA256=digest app_mapping=app issuer_mapping=issuer',
    'profile=breg claim=false candidate=true standard=false mounted_journal=false REFERENCE_UID=1 REFERENCE_GID=1',
    'proof_path=/dev/null receipt="$scratch/receipt"',
    'compose_files=("$@")',
    compose,
    'input_id=$(stat -c %d:%i "$source")',
    'if [[ ! -e "$scratch/ledger-ownership" ]]; then',
    runner.split('\n').find(line => line.includes('>"$scratch/ledger-ownership"')),
    'fi',
    setup, cleanup, startup, command,
  ].join('\n')
  const members = evidence?.containers ?? ''
  const inspected = evidence?.volumes ?? ''
  const result = spawnSync('/bin/bash', ['--norc', '-euo', 'pipefail', '-c', script, 'bash', ...overlays], {
    encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe', 'pipe'],
    env: {
      PATH: '/nonexistent', scratch, source, mount, result: String(status), busy: String(!!busy), project, members, inspected, output,
      ids: members.split('\n').map(line => line.split(' ')[0]).join('\n'),
      names: inspected.split('\n').map(line => line.split(' ')[1]).join('\n'),
      node_bin: process.execPath, guard: fileURLToPath(new URL('provided-ledger.mjs', import.meta.url)),
      scanner: fileURLToPath(new URL('ledger-logs.mjs', import.meta.url)),
      listing: evidence?.fail === 'containers' ? 'failed' : evidence?.fail ?? 'ok', diagnostic,
    },
  })
  // A missing runner variable can mimic an expected refusal with exit status 1.
  assert.equal(result.stderr.match(/\b\w+: unbound variable\b/u)?.[0], undefined)
  return result
}

// Run the connection setup before either ownership change. Only the renderer
// supplies the ledger file, so a collection before rendering cannot succeed.
function comparisonFixture(t, candidate = false) {
  const scratch = fs.mkdtempSync(join(tmpdir(), 'ledger comparisons-'))
  t.after(() => fs.rmSync(scratch, { recursive: true }))
  const config = join(scratch, 'input')
  const project = composeArgs[2]
  const overlays = [candidate ? 'candidate-host.compose.yaml' : 'compose.local.yaml', join(config, 'connections.compose.json')]
  const args = ['compose', '--project-name', project, ...overlays.flatMap(file => ['--file', file])]
  const { state, inputs, run } = rotationFixture(t, args, scratch)
  const files = mockLedgerLogs(t, state, inputs, args)
  for (const mock of [fs.readFileSync, fs.readdirSync, fs.unlinkSync, fs.writeFileSync]) mock.mock.restore()
  const credential = join(config, ledgerCredential)
  fs.mkdirSync(dirname(credential), { recursive: true, mode: 0o700 })
  for (const [file, value] of [...files, [adminInput, state.admin]]) {
    fs.mkdirSync(dirname(join(config, file)), { recursive: true, mode: 0o700 })
    fs.writeFileSync(join(config, file), value, { mode: 0o600 })
  }
  fs.writeFileSync(join(scratch, 'pending'), JSON.stringify(state.credential), { mode: 0o600 })
  const start = runner.indexOf('if [[ "$profile" == breg ]]', runner.indexOf('node "$fixture"'))
  const end = runner.indexOf('# No Compose resources exist', start)
  assert.ok(start > 0 && end > start && end < runner.indexOf('sudo -n chown -R 999:999'))
  const script = [
    'umask 077',
    'profile=breg claim=false rstack=: REGISTRY_FUNCTIONS_BUNDLE="$scratch/bundle"',
    'stat() { /usr/bin/stat "$@"; }',
    'node() { "$node_bin" "$@"; }',
    'python3() { /bin/mv "$scratch/pending" "$REFERENCE_CONFIG/connection-credentials/connection-ledger"; printf "overlay\\n"; }',
    runner.slice(start, end),
  ].join('\n')
  const result = spawnSync('/bin/bash', ['--norc', '-euo', 'pipefail', '-c', script], {
    encoding: 'utf8', env: { PATH: '/nonexistent', scratch, REFERENCE_CONFIG: config, candidate: String(candidate),
      recipe: fileURLToPath(new URL('..', import.meta.url)), node_bin: process.execPath },
  })
  assert.equal(result.status, 0)
  assert.ok(!result.stdout && !result.stderr && fs.existsSync(credential))
  const comparisonFiles = () => fs.readdirSync(scratch).filter(name => !['input', 'ledger-ownership'].includes(name))
  const comparisons = comparisonFiles()
  function privateComparison() {
    assert.equal(comparisons.length, 1)
    assert.ok(isDeepStrictEqual(comparisonFiles(), comparisons))
    const info = fs.lstatSync(join(scratch, comparisons[0]))
    assert.ok(info.isFile() && info.size > 0 && info.uid === process.getuid())
    assert.equal(info.mode & 0o7777, 0o600)
    return info
  }
  const values = new Set(files.map(([file, value]) => file.endsWith('-database-url') ? new URL(value).password : value))
  values.add(state.admin)
  values.add(new URL(state.admin).password)
  values.add(state.original)
  state.renderMapped = () => {
    fs.writeFileSync(credential, JSON.stringify({ user: role, password: state.rotated }), { mode: 0o600, flag: 'wx' })
    return state.render
  }
  function loseAccess() {
    for (const [file] of files) {
      if (/^(postgres|thunderid)\//u.test(file)) fs.chmodSync(join(config, file), 0)
    }
  }
  function exit(status, log, { interrupt = false } = {}) {
    fs.writeFileSync(join(scratch, 'service.log'), log || 'ready', { mode: 0o600 })
    const evidence = { containers: applicationContainer + ' ' + overlays.join(',') }
    const source = fs.existsSync(config) ? config : join(scratch, 'stopped/input')
    const result = runExit({ scratch, source, mount: project, status, overlays, project, evidence, interrupt })
    const output = result.stdout + result.stderr
    assert.ok(![...values, state.rotated].some(value => output.includes(value)))
    if (interrupt) assert.ok(result.output[3] === (interrupt === 'preview' ? 'TERM\ndown\n' : 'down\nTERM\n'))
    const expectedStatus = status || (interrupt ? 143 : log ? 1 : 0)
    // Finalization is stubbed, so retaining scratch cannot mask a missing unlink.
    assert.deepEqual({
      status: result.status,
      detected: output.includes('A database credential appears in a service log.'),
      receipt: fs.existsSync(join(scratch, 'receipt')),
      down: result.output[3].includes('down'),
      unlinked: comparisons.every(file => !fs.existsSync(join(scratch, file))),
    }, { status: expectedStatus, detected: !!log, receipt: !expectedStatus, down: true, unlinked: true })
  }
  return { scratch, config, args, privateComparison, values, loseAccess, state, inputs, run, exit }
}

for (const candidate of [false, true]) {
  test('ledger comparisons stay private from ' + (candidate ? 'candidate' : 'local') + ' setup through rotation', async t => {
    const { privateComparison, run } = comparisonFixture(t, candidate)
    const before = privateComparison()
    await run()
    const after = privateComparison()
    assert.ok(before.ino === after.ino && before.size < after.size)
  })
}

test('a fresh EXIT scan with readable inputs releases a clean receipt', t => {
  comparisonFixture(t).exit(0)
})

test('a fresh EXIT scan with readable inputs withholds the receipt on a current password match', t => {
  const { exit, state } = comparisonFixture(t)
  exit(0, state.original)
})

test('a fresh EXIT scan detects the sibling password after its file disappears', t => {
  const { config, args, state, values, exit } = comparisonFixture(t)
  childProcess.spawnSync.mock.mockImplementation((command, argv) => {
    if (command !== 'docker') throw new Error('Unexpected tool')
    if (argv.includes('connections-provision')) return { status: 0, stdout: siblingReport, stderr: '' }
    if (argv[0] === 'exec') return { status: 0, stdout: 'ok', stderr: '' }
    throw new Error('Unexpected Docker invocation')
  })
  proveLedgerIsolation({ config, composeArgs: args, applicationContainer, manifest, passwords: state.passwords })
  const path = join(config, 'connection-credentials/connection-sibling.json')
  const { password } = JSON.parse(fs.readFileSync(path, 'utf8'))
  assert.ok(password && !values.has(password))
  values.add(password)
  fs.unlinkSync(path)
  exit(0, password)
})

test('TERM during preview cleanup preserves the door failure, EXIT scan and comparison unlink', t => {
  const { state, exit, privateComparison } = comparisonFixture(t)
  privateComparison()
  exit(37, state.original, { interrupt: 'preview' })
})

for (const interrupt of ['preview', 'finalize']) {
  test(`TERM during ${interrupt} after a successful door withholds the receipt and unlinks comparisons`, t => {
    comparisonFixture(t).exit(0, undefined, { interrupt })
  })
}

test('ledger comparisons reach the first door scan after both ownership changes', t => {
  const { config, loseAccess, state, inputs, values } = comparisonFixture(t)
  loseAccess()
  collectLedgerCredentials(config, state.passwords)
  inputs.scanLogs()
  for (const value of values) {
    state.log.stderr = value
    refuses(inputs.scanLogs, 'A database credential appears in a service log.')
  }
})

test('ledger comparisons catch each Session database password on either stream after both ownership changes', t => {
  const { config, loseAccess, state, inputs } = comparisonFixture(t)
  loseAccess()
  for (const role of ['migration', 'runtime']) {
    const password = new URL(state.passwordFiles.get(join(config, `session/secrets/${role}-database-url`))).password
    for (const stream of ['stdout', 'stderr']) {
      state.log = { status: 0, stdout: '', stderr: '', [stream]: 'prefix ' + password + ' suffix' }
      refuses(inputs.scanLogs, 'A database credential appears in a service log.')
    }
  }
  state.log = { status: 0, stdout: '', stderr: '' }
  inputs.scanLogs()
})

test('ledger comparisons survive loss of input access until a clean EXIT releases the receipt', t => {
  const { loseAccess, exit } = comparisonFixture(t)
  loseAccess()
  exit(0)
})

test('ledger comparisons detect an unreadable issuer password at EXIT after setup failure', t => {
  const { loseAccess, state, inputs, exit } = comparisonFixture(t)
  loseAccess()
  exit(37, state.passwordFiles.get(join(inputs.config, 'thunderid/bootstrap-secrets/ADMIN_PASSWORD')))
})

test('EXIT still compares the original password when a failed restore parks the input', async t => {
  const { scratch, config, state, run, exit } = comparisonFixture(t)
  await run()
  fs.mkdirSync(join(scratch, 'stopped'))
  fs.renameSync(config, join(scratch, 'stopped/input'))
  exit(37, state.original)
})

test('a later scan refuses an unreadable comparison file even with the credentials in memory', t => {
  const { scratch, inputs, privateComparison } = comparisonFixture(t)
  inputs.scanLogs()
  privateComparison()
  fs.chmodSync(join(scratch, 'ledger-comparisons'), 0)
  refuses(inputs.scanLogs, 'Could not read the ledger proof credentials.')
})

test('rotation cannot recreate a lost comparison file or redeploy', async t => {
  const { scratch, state, run } = comparisonFixture(t)
  const path = join(scratch, 'ledger-comparisons')
  const render = state.renderMapped
  state.renderMapped = () => {
    const result = render()
    fs.unlinkSync(path)
    return result
  }
  await assert.rejects(run, error => error.message === 'Could not verify rotation of the provided ledger credential.'
    && !error.cause && Object.keys(error).length === 0)
  assert.deepEqual({
    recreated: fs.existsSync(path),
    deployed: state.steps.some(step => step[0] === 'up'),
  }, { recreated: false, deployed: false })
})

for (const generation of ['original', 'rotated']) {
  test('ledger comparisons retain the ' + generation + ' password for an independent EXIT after rotation', async t => {
    const { state, run, exit, config } = comparisonFixture(t)
    await run()
    // The original was unlinked. Hide the replacement for its own comparison too.
    if (generation === 'rotated') fs.chmodSync(join(config, ledgerCredential), 0)
    exit(0, state[generation])
  })
}

test('ledger comparisons retain the replacement at EXIT even when the renderer fails after creation', async t => {
  const { state, run, config, scratch, exit } = comparisonFixture(t)
  state.render.status = 1
  await assert.rejects(run, error => error.message === 'Could not verify rotation of the provided ledger credential.')
  // No successful post-render scan and no remaining input can supply this value.
  fs.renameSync(join(config, ledgerCredential), join(scratch, 'parked'))
  exit(37, state.rotated)
})

for (const [phase, displaced, mount] of [
  ['failed unmount', false, 'proof'], ['displacement', true, 'absent'], ['extraction', true, 'proof'],
  ['foreign mount', true, 'other'],
]) {
  test('door failure survives EXIT with ordered overlays after ' + phase, t => {
    assert.equal(interruptedProof(t, { displaced, mount, status: 37, busy: true }).status, 37)
  })
}

test('a missing rollout environment cannot interrupt the independent exit scan or teardown', t => {
  for (const displaced of [false, true]) {
    assert.equal(interruptedProof(t, { displaced, mount: 'proof', status: 37, busy: true, outside: true }).status, 37)
  }
})

test('only successful teardown of the runner journal can release the receipt', t => {
  for (const mount of ['other', 'absent', 'proof']) {
    assert.equal(interruptedProof(t, { mount, status: 0 }).status, mount === 'proof' ? 0 : 1)
  }
  assert.equal(interruptedProof(t, { mount: 'proof', status: 0, busy: true }).status, 1)
})

test('a successful door exit requires exactly one proved object before releasing the receipt', t => {
  const projection = {
    registrationReplay: { committed: 1 }, codeOnlyRollout: {}, functionTimeouts: {}, hostFailure: {}, journalRecovery: {},
  }
  const proof = JSON.stringify({ doors: 'proved', ...projection, products: 2 })
  for (const output of ['', proof + '\ndoor-canary', '[]', '{"registrationReplay":"door-canary"}',
    '{"doors":"door-canary"}', proof + '\n' + proof]) {
    const result = interruptedProof(t, { mount: 'proof', status: 0, output })
    assert.equal(result.status, 1)
    assert.ok(result.stderr.includes('Reference host proof refused.'))
    assert.ok(!/door-canary|jq:|registrationReplay|finalize/u.test(result.stderr))
  }
  const result = interruptedProof(t, { mount: 'proof', status: 0, output: proof })
  assert.equal(result.status, 0)
  assert.equal(result.stderr.split('\n')[0], JSON.stringify(projection))
})

// Reuse the child's private directory and Docker evidence in the parent trap.
// The same nonzero door status also occurs on an ordinary stop failure.
function checkFailedExit({ scratch, project, args, evidence, volumes }, refused, status = 37) {
  const overlays = args.filter((_, i) => args[i - 1] === '--file')
  const stopped = join(scratch, 'stopped/input')
  const source = status && fs.existsSync(stopped) ? stopped : join(scratch, 'input')
  const diagnostic = randomUUID()
  const result = runExit({ scratch, source, mount: project, status, overlays, project, evidence, diagnostic })
  assert.equal(result.status, status || 1)
  assert.ok(result.stderr.includes('scan ' + source) && result.stderr.includes('Reference host proof failed.'))
  assert.ok(!fs.existsSync(join(scratch, 'receipt')) && !result.stderr.includes('finalize'))
  const output = result.stdout + result.stderr
  const removals = result.output[3]
  const removed = target => removals.includes('down') || removals.includes(target)
  const ids = evidence.containers.split('\n').map(line => line.split(' ')[0])
  const values = [diagnostic, evidence.raw, ...ids, ...volumes, 'another', '10:01:00Z', '10:03:00Z']
  const privateOutput = result.stdout === '' && !values.some(value => output.includes(value))
  if (refused) {
    assert.deepEqual({ targeted: refused.some(removed), privateOutput }, { targeted: false, privateOutput: true })
    assert.ok(!removals && result.stderr.includes('Could not verify ledger teardown ownership.'))
  } else {
    assert.ok([...ids, ...volumes].every(removed) && privateOutput)
    if (evidence.fail === 'down') assert.ok(output.includes('Could not tear down the ledger project.'))
  }
}

test('EXIT leaves a rejected project member from another overlay alone', async t => {
  const fixture = await backupFixture(t)
  const { evidence, scratch } = fixture
  evidence.containers = evidence.containers.replace(scratch, '/another')
  refuses(fixture.stop, 'Could not verify the ledger backup resources.')
  checkFailedExit(fixture, [postgres])
})

test('EXIT leaves a foreign volume alone even when its name matches', async t => {
  const fixture = await backupFixture(t)
  const { evidence, project, volumes } = fixture
  evidence.volumes = evidence.volumes.replace('"' + project + '"', '"another"')
  refuses(fixture.stop, 'Could not verify the ledger backup resources.')
  checkFailedExit(fixture, [volumes[0]])
})

test('EXIT leaves a changed volume alone after recreation refuses its timestamp', async t => {
  const fixture = await recoveredFixture(t, true)
  const { evidence, volumes } = fixture
  evidence.volumes = evidence.volumes.replace('10:00:00Z', '10:01:00Z')
  refuses(fixture.recreate, recreateFailure)
  checkFailedExit(fixture, [volumes[0]])
})

test('EXIT refuses teardown privately after failed ownership enumeration', async t => {
  const fixture = await backupFixture(t)
  fixture.evidence.fail = 'containers'
  refuses(fixture.stop, 'Could not verify the ledger backup resources.')
  assert.ok(fixture.steps.includes('containers') && !fixture.steps.includes('stop'))
  checkFailedExit(fixture, [postgres, provisioner, fixture.application])
})

test('EXIT still cleans the owned project after an ordinary stop failure', async t => {
  const fixture = await backupFixture(t)
  fixture.evidence.stopFailure = true
  refuses(fixture.stop, 'Could not stop the ledger fixture.')
  assert.ok(fixture.steps.includes('stop'))
  checkFailedExit(fixture)
})

test('EXIT preserves an ownership refusal even if a later listing looks complete', async t => {
  const fixture = await backupFixture(t)
  fixture.evidence.fail = 'containers'
  refuses(fixture.stop, 'Could not verify the ledger backup resources.')
  fixture.evidence.fail = undefined
  checkFailedExit(fixture, [postgres])
})

test('EXIT compares stopped IDs even when the replacement has the same overlays', async t => {
  const fixture = await recoveredFixture(t)
  fixture.evidence.containers = fixture.evidence.containers.replace(postgres, 'f'.repeat(64))
  checkFailedExit(fixture, [fixture.application])
})

test('EXIT cannot adopt volumes from a failed create', async t => {
  const fixture = await recoveredFixture(t)
  fixture.evidence.fail = 'create'
  refuses(fixture.recreate, recreateFailure)
  checkFailedExit(fixture, fixture.volumes)
})

test('EXIT can retry removal of the intact stopped project', async t => {
  const fixture = await recoveredFixture(t)
  fixture.evidence.fail = 'remove containers'
  refuses(fixture.recreate, recreateFailure)
  checkFailedExit(fixture)
})

test('EXIT keeps a failed teardown private and withholds the receipt', async t => {
  const fixture = await backupFixture(t)
  fixture.evidence.fail = 'down'
  checkFailedExit(fixture, undefined, 0)
})

test('EXIT checks the fresh volumes and original overlays after partial startup', async t => {
  const fixture = await volumeFixture(t)
  const { evidence, volumes, scratch } = fixture
  evidence.containers = evidence.containers.split('\n')[0]
  checkFailedExit(fixture)
  const { containers } = evidence
  evidence.containers = containers.replace(scratch, '/another')
  checkFailedExit(fixture, [postgres])
  evidence.containers = containers
  evidence.volumes = evidence.volumes.replace('10:02:00Z', '10:03:00Z')
  checkFailedExit(fixture, volumes, 0)
})

test('EXIT checks ownership before backup and withholds success on inventory failure', async t => {
  const fixture = await backupFixture(t)
  const { evidence, volumes, scratch } = fixture
  for (const fail of ['containers', 'volumes', 'inspect']) {
    evidence.fail = fail
    checkFailedExit(fixture, volumes, 0)
  }
  evidence.fail = undefined
  const { containers } = evidence
  evidence.containers = containers.replace(scratch, '/another')
  checkFailedExit(fixture, [postgres])
  evidence.containers = containers
  evidence.volumes = evidence.volumes.split('\n')[1]
  checkFailedExit(fixture)
  evidence.volumes = evidence.volumes.replace('"issuer-certs"', '"issuer-secrets"')
  checkFailedExit(fixture, volumes)
})

test('recreation checks all five private archives and the restored inputs before removing anything', async t => {
  const { recreate, backup, scratch, steps, env } = await recoveredFixture(t)
  for (const name of archiveNames) {
    const file = join(backup, name)
    const aside = join(scratch, name)
    fs.renameSync(file, aside)
    refuses(recreate, recreateFailure)
    fs.renameSync(aside, file)
    fs.chmodSync(file, 0o640)
    refuses(recreate, recreateFailure)
    fs.chmodSync(file, 0o600)
    const original = fs.readFileSync(file)
    fs.appendFileSync(file, 'changed')
    refuses(recreate, recreateFailure)
    fs.writeFileSync(file, original)
  }
  env.REFERENCE_CONFIG = join(scratch, 'stopped/input')
  refuses(recreate, recreateFailure)
  delete env.REFERENCE_CONFIG
  fs.renameSync(join(scratch, 'artifacts/bregctl'), join(scratch, 'withheld'))
  refuses(recreate, recreateFailure)
  assert.ok(!steps.some(step => replacement.includes(step) || step === 'unexpected'))
})

for (const step of replacement) {
  test('partial recreation retains the backup and blocks extraction after failure at ' + step, async t => {
    const { recreate, restoreVolumes, steps, backup, evidence, targets } = await recoveredFixture(t)
    evidence.fail = step
    refuses(recreate, recreateFailure)
    assert.deepEqual(steps.filter(value => replacement.includes(value)), replacement.slice(0, replacement.indexOf(step) + 1))
    assert.ok(!steps.includes('unexpected'))
    steps.length = 0
    refuses(restoreVolumes, volumeFailure)
    assert.deepEqual(steps, [])
    assert.deepEqual(fs.readdirSync(backup).sort(), [...archiveNames].sort())
    assert.ok(targets.every(path => !fs.readdirSync(path).length))
  })
}

test('recreation refuses a successful create that leaves the old volumes behind', async t => {
  const { recreate, restoreVolumes, steps, evidence } = await recoveredFixture(t)
  evidence.skip = 'create'
  refuses(recreate, recreateFailure)
  refuses(restoreVolumes, volumeFailure)
  assert.ok(steps.includes('create') && !steps.includes('unexpected'))
})

test('volume recovery checks every empty target before restoring the matching private contents', async t => {
  const { restoreVolumes, targets, steps, scratch } = await volumeFixture(t)
  restoreVolumes()
  assert.deepEqual(steps.filter(step => step !== 'sha256sum'), ['volumes', 'running', ...emptySteps,
    ...volumeNames.flatMap(name => ['extract ' + name, 'compare ' + name])])
  for (const [i, target] of targets.entries()) {
    const source = join(scratch, volumeNames[i], 'data')
    const restored = join(target, 'data')
    assert.ok(fs.readFileSync(source).equals(fs.readFileSync(restored)))
    const { uid, gid, mode } = fs.statSync(source)
    const info = fs.statSync(restored)
    assert.ok(info.uid === uid && info.gid === gid && info.mode === mode)
  }
})

test('volume recovery requires completed config and outside recovery for the same project', async t => {
  const { recover, recreate, restoreVolumes, evidence, steps } = await journalFixture(t)
  refuses(recreate, recreateFailure)
  refuses(restoreVolumes, volumeFailure)
  assert.deepEqual(steps, [])
  evidence.fail = 'extract'
  refuses(recover, 'Could not restore the stopped ledger configuration.')
  steps.length = 0
  refuses(recreate, recreateFailure)
  refuses(restoreVolumes, volumeFailure)
  assert.deepEqual(steps, [])
})

test('volume recovery rejects missing, stale or foreign volumes before mounting any target', async t => {
  const { restoreVolumes, args, project, evidence, steps } = await volumeFixture(t)
  const other = 'reference-breg-fedcba9876543210'
  const lines = evidence.volumes.split('\n')
  const last = lines[2]
  for (const change of [
    last.replace(project, other), last.replace('"' + project, '"' + other), last.replace('"issuer-secrets"', '"issuer-certs"'),
    last.replace('10:02:00Z', '10:00:00Z'), last.replace('10:02:00Z', '10:03:00Z'), last.replace('10:02:00Z', ''), '',
  ]) {
    evidence.volumes = [lines[0], lines[1], change].join('\n')
    refuses(restoreVolumes, volumeFailure)
  }
  evidence.volumes = lines.join('\n')
  evidence.status = 1
  refuses(restoreVolumes, volumeFailure)
  evidence.status = 0
  args[4] = other
  refuses(restoreVolumes, volumeFailure)
  assert.ok(steps.every(step => step === 'volumes'))
})

test('volume recovery refuses a copy started after recreation', async t => {
  const { restoreVolumes, evidence, steps } = await volumeFixture(t)
  evidence.running = postgres
  refuses(restoreVolumes, volumeFailure)
  assert.ok(steps.includes('running') && !steps.some(step => step.startsWith('empty ') || step === 'unexpected'))
})

test('volume recovery refuses even a hidden file in the last volume before writing the first', async t => {
  const { restoreVolumes, targets, steps, evidence } = await volumeFixture(t)
  const file = join(targets[2], '.existing')
  fs.writeFileSync(file, evidence.raw)
  refuses(restoreVolumes, volumeFailure)
  assert.deepEqual(steps.filter(step => step.startsWith('empty ')), emptySteps)
  assert.ok(!steps.some(step => step.startsWith('extract ') || step === 'unexpected'))
  assert.ok(fs.readFileSync(file, 'utf8') === evidence.raw)
  assert.ok(targets.slice(0, 2).every(path => !fs.readdirSync(path).length))
})

test('volume recovery rejects swapped valid archives with identical member names before extraction', async t => {
  const { restoreVolumes, backup, targets, steps, scratch } = await volumeFixture(t)
  const saved = join(scratch, 'saved')
  const [certs, secrets] = archiveNames.slice(1, 3).map(name => join(backup, name))
  fs.renameSync(certs, saved)
  fs.renameSync(secrets, certs)
  fs.renameSync(saved, secrets)
  refuses(restoreVolumes, volumeFailure)
  assert.ok(!steps.some(step => step.startsWith('extract ') || step === 'unexpected'))
  assert.ok(targets.every(path => !fs.readdirSync(path).length))
})

for (const fault of ['fail', 'skip']) {
  test('volume recovery stops privately on a partial extraction (' + fault + ')', async t => {
    const { restoreVolumes, targets, steps, evidence } = await volumeFixture(t)
    evidence[fault] = 'extract issuer-certs'
    refuses(restoreVolumes, volumeFailure)
    assert.ok(steps.includes('extract issuer-certs') && !steps.includes('extract issuer-secrets'))
    assert.ok(fs.existsSync(join(targets[0], 'data')) && !fs.readdirSync(targets[2]).length)
  })
}

const ledgerMark = 'registry-functions:' + manifest.serviceId + '/ledger'
const originalCatalog = {
  databaseOwner: 'postgres', registrationOwner: role, migrationOwner: role,
  roleComment: ledgerMark, databaseComment: ledgerMark,
}

async function restoreFixture(t, candidate = true) {
  const fixture = await recoveryFixture(t, candidate)
  const { state, application: previous, inputs, restore, steps, evidence } = fixture
  const inventory = state.backup
  const rotationStatus = state.status
  Date.now.mock.mockImplementation(() => {
    steps.push('time')
    return Date.parse('2026-01-01T10:02:00Z')
  })
  const up = ['up', '--wait', '--wait-timeout', '60', '--no-build', '--pull', 'never']
  let catalog = { ...originalCatalog }
  state.readCatalog = (args, input) => {
    const connection = args.find(arg => arg.includes('sslmode='))?.split(' ') ?? []
    const ca = connection.find(option => option.startsWith('sslrootcert='))?.slice('sslrootcert='.length)
    const target = ['host=postgres', 'dbname=' + database, 'user=' + role, 'sslmode=verify-full',
      'options=-cdefault_transaction_read_only=on']
    if (!args.includes('-i') || !args.includes('--rm') || args[args.indexOf('--pull') + 1] !== 'never'
      || !args.includes('--read-only') || args[args.indexOf('--user') + 1] !== 'nobody'
      || args[args.indexOf('--cap-drop') + 1] !== 'ALL' || !args.includes('no-new-privileges:true')
      || !args.includes(postgresImage) || args[args.indexOf('--network') + 1] !== fixture.project + '_database'
      || !target.every(option => connection.includes(option)) || !ca || !args.includes(join(inputs.config, postgresCa) + ':' + ca + ':ro')
      || args.some(arg => arg.includes('connections-admin') || arg.includes(state.rotated) || arg.includes(state.admin))
      || input !== state.rotated + '\n') throw new Error('Unexpected catalog connection.')
    const sql = args.at(-1)
    const facts = ['datdba', "'postgres'", 'public.registration_markers', 'public.registry_migrations',
      'pg_roles', 'current_user', "'pg_authid'", "'pg_database'"]
    if (!/^\s*SELECT\b/iu.test(sql) || /;\s*\S/u.test(sql) || !facts.every(term => sql.includes(term))
      || !['relowner', 'shobj_description', ledgerMark].every(term => sql.split(term).length === 3)
      || /\b(?:FROM|JOIN)\s+(?:pg_catalog\.)?pg_authid\b/iu.test(sql)) {
      throw new Error('Unexpected catalog query.')
    }
    steps.push('catalog')
    if (catalog.closed) return { status: 1, stderr: evidence.raw, stdout: '' }
    // Only the results of the five comparisons leave PostgreSQL.
    const stdout = Object.keys(originalCatalog).map(key => catalog[key] === originalCatalog[key] ? 't' : 'f').join('|')
    return { status: 0, stdout, stderr: catalog.stderr ?? 'Password: ' }
  }
  const { compose } = inputs
  inputs.compose = (...args) => {
    if (args[0] !== 'up') return compose(...args)
    state.backup = undefined
    state.steps = steps
    if (isDeepStrictEqual(args, [...up, 'postgres'])) {
      steps.push('postgres ready')
      if (evidence.fail === 'postgres ready') throw new Error(evidence.raw)
      return
    }
    steps.push(isDeepStrictEqual(args, up) ? 'deploy' : 'unexpected')
    // A later matching catalog and exact present report cannot prove what was restored.
    catalog = originalCatalog
    evidence.containers = evidence.containers.replace(previous, state.application)
    evidence.id = state.application
    evidence.logIds = [state.application, postgres, provisioner]
    if (evidence.fail === 'deploy') throw new Error(evidence.raw)
  }
  state.log = { status: 0, stdout: '', stderr: '' }
  state.script = undefined
  state.application = 'f'.repeat(64)
  state.postgresState = 'running 0 2026-01-01T10:02:00Z -'
  state.status = 'exited 0 2026-01-01T10:02:01Z 2026-01-01T10:02:02Z'
  state.applicationState = 'running 0 2026-01-01T10:02:03Z -'
  function stopRestored(compose = inputs.compose) {
    state.backup = inventory
    return fixture.stopRestored(compose)
  }
  return { ...fixture, previous, rotationStatus, catalog, restore: () => restore(inputs), stopRestored }
}

for (const candidate of [false, true]) {
  test(`restore reads the original registration over verified TLS in the replacement ${candidate ? 'candidate' : 'local'} host`, async t => {
    const { state, previous, firstScript, restore, steps } = await restoreFixture(t, candidate)
    assert.ok(previous !== state.replacement, 'The last host before restore must be the rollout, after rotation.')
    assert.ok(restore() === state.application)
    assert.ok(state.script === firstScript)
    assert.deepEqual(steps.slice(-7), ['compare issuer-secrets', 'time', 'postgres ready', 'catalog', 'deploy', 'original', 'scan'])
    assert.ok(!steps.includes('unexpected'))
  })
}

for (const [detail, change] of [
  ['database owner', { databaseOwner: role }],
  ['registration table owner', { registrationOwner: 'postgres' }],
  ['migration table owner', { migrationOwner: 'postgres' }],
  ['role comment', { roleComment: 'registry-functions:sibling/ledger' }],
  ['database comment', { databaseComment: 'registry-functions:sibling/ledger' }],
  ['closed unmarked database', { databaseComment: null, closed: true }],
]) {
  test('restore refuses a changed catalog before reapplication and receipt for ' + detail, async t => {
    const fixture = await restoreFixture(t)
    Object.assign(fixture.catalog, change)
    const { runProof, output } = restoreBrowser(fixture)
    const error = await runProof().then(() => undefined, error => error)
    assert.ok(!fixture.steps.includes('deploy'), 'Provisioning could mask a changed catalog.')
    const start = fixture.steps.indexOf('time')
    assert.deepEqual(fixture.steps.slice(start, start + 4), ['time', 'postgres ready', 'catalog', 'scan'])
    assert.deepEqual(fixture.steps.slice(-5), ['running', 'list', 'application', 'postgres', 'provisioner'])
    assert.ok(error?.message === 'Could not verify the restored ledger catalog.' && !error.cause && Object.keys(error).length === 0)
    assert.ok(output.length === 0)
    checkFailedExit(fixture)
  })
}

for (const [step, failure] of [
  ['extract', 'Could not restore the stopped ledger configuration.'],
  ['create', recreateFailure],
  ['compare issuer-secrets', volumeFailure],
]) {
  test('restore never deploys after failure at ' + step, async t => {
    const { restore, stopRestored, steps, evidence } = await restoreFixture(t)
    evidence.fail = step
    refuses(restore, failure)
    const before = steps.length
    stopRestored()
    assert.equal(steps.length, before)
    assert.ok(steps.includes(step) && !steps.includes('deploy') && !steps.includes('unexpected'))
  })
}

test('a failed PostgreSQL wait stops and scans the partial restore without deploying or issuing a receipt', async t => {
  const fixture = await restoreFixture(t)
  fixture.evidence.fail = 'postgres ready'
  const { runProof, output, steps } = restoreBrowser(fixture)
  await assert.rejects(runProof(), { message: 'Could not verify the restored ledger catalog.' })
  assert.ok(!fixture.steps.includes('catalog') && !fixture.steps.includes('deploy'))
  assert.deepEqual(steps.slice(-2), ['stop', 'scan'])
  assert.deepEqual(fixture.steps.slice(-5), ['running', 'list', 'application', 'postgres', 'provisioner'])
  assert.deepEqual(output, [])
  checkFailedExit(fixture)
})

test('restore scans even a failed deployment and keeps the original failure private', async t => {
  const { restore, stopRestored, state, steps, evidence } = await restoreFixture(t)
  evidence.fail = 'deploy'
  state.log.stderr = state.original
  refuses(restore, 'Could not deploy the restored ledger fixture.')
  assert.deepEqual(steps.slice(-2), ['deploy', 'scan'])
  stopRestored()
  assert.deepEqual(steps.slice(-5), ['containers', 'names', 'volumes', 'stop', 'running'])
})

const stopRefusal = (step, detail) =>
  `Could not stop the ledger fixture. Failed to ${step}${detail ? ` (${detail})` : ''}.`

for (const [fault, step] of [
  ['foreign overlay', 'verify the containers and volumes'], ['changed volume', 'verify the containers and volumes'],
  ['failed listing', 'verify the containers and volumes'], ['missing ownership snapshot', 'match the restored volumes'],
]) {
  test('final stop refuses a ' + fault + ' and preserves the refusal for EXIT', async t => {
    const fixture = await restoreFixture(t)
    const { evidence, steps, scratch } = fixture
    fixture.restore()
    const { containers, volumes } = evidence
    if (fault === 'foreign overlay') evidence.containers = evidence.containers.replace(scratch, '/another')
    if (fault === 'changed volume') evidence.volumes = evidence.volumes.replace('10:02:00Z', '10:03:00Z')
    if (fault === 'failed listing') evidence.fail = 'containers'
    if (fault === 'missing ownership snapshot') fs.writeFileSync(join(scratch, 'ledger-ownership'), 'null')
    steps.length = 0
    refuses(fixture.stopRestored, stopRefusal(step))
    assert.ok(!steps.includes('stop') && !steps.includes('unexpected'))
    Object.assign(evidence, { containers, volumes, fail: undefined })
    checkFailedExit(fixture, [postgres])
  })
}

test('final stop refuses a still running restored project without blocking ordinary cleanup', async t => {
  const fixture = await restoreFixture(t)
  fixture.restore()
  fixture.evidence.running = postgres
  refuses(fixture.stopRestored, stopRefusal('confirm that no container runs', '1 still running'))
  assert.deepEqual(fixture.steps.slice(-2), ['stop', 'running'])
  checkFailedExit(fixture)
})

test('final stop names each step that fails and no part of its error', async t => {
  const fixture = await restoreFixture(t)
  const { state, args, evidence, scratch } = fixture
  fixture.restore()
  const snapshot = join(scratch, 'ledger-ownership')
  const saved = fs.readFileSync(snapshot)
  const refused = (step, detail, compose) => {
    refuses(() => fixture.stopRestored(compose), stopRefusal(step, detail))
    fs.writeFileSync(snapshot, saved)
  }
  // A JSON parser repeats the text it refuses.
  fs.writeFileSync(snapshot, state.original)
  refused('read the ownership snapshot')
  for (const [step, failing] of [['clear the ownership snapshot', 1], ['write the ownership snapshot', 2]]) {
    const write = fs.writeFileSync
    let writes = 0
    const mock = t.mock.method(fs, 'writeFileSync', (path, ...rest) => {
      if (path === snapshot && ++writes === failing) throw new Error(state.original)
      return write(path, ...rest)
    })
    refuses(() => fixture.stopRestored(), stopRefusal(step))
    mock.mock.restore()
    fs.writeFileSync(snapshot, saved)
  }
  const overlay = args.at(-1)
  args[args.length - 1] = join(scratch, state.original)
  refused('name the project')
  args[args.length - 1] = overlay
  for (const [error, detail] of [
    ['Ledger probe command failed: exit 1.', 'exit 1'], ['Ledger probe command failed: SIGKILL.', 'SIGKILL'],
    ['Ledger probe command failed: ' + state.original, undefined], [state.original, undefined],
  ]) refused('run Compose stop', detail, () => { throw new Error(error) })
  evidence.running = [postgres, provisioner].join('\n')
  refused('confirm that no container runs', '2 still running')
  evidence.running = undefined
  assert.equal(fixture.stopRestored().length, 3)
})

test('the ledger proof gives a Docker call a minute before it ends it', async t => {
  const fixture = await restoreFixture(t)
  fixture.restore()
  const { spawnSync: run } = childProcess
  const limits = new Set()
  t.mock.method(childProcess, 'spawnSync', (command, args, options) => {
    limits.add(options.timeout)
    return run(command, args, options)
  })
  fixture.stopRestored()
  assert.deepEqual([...limits], [60_000])
})

for (const [stream, value] of [['stdout', 'original'], ['stderr', 'rotated']]) {
  test('restore refuses a known password on ' + stream + ' after a successful deployment', async t => {
    const { restore, state, steps } = await restoreFixture(t)
    state.log[stream] = state[value]
    refuses(restore, 'A database credential appears in a service log.')
    assert.deepEqual(steps.slice(-2), ['original', 'scan'])
  })
}

test('restore refuses incomplete log collection without exposing child output', async t => {
  const { restore, state } = await restoreFixture(t)
  state.log = { status: 1, stdout: state.original, stderr: state.rotated }
  refuses(restore, 'Could not collect all service logs.')
})

for (const [detail, change] of [
  ['previous PostgreSQL start', ({ state }) => { state.postgresState = 'running 0 2026-01-01T10:01:59Z -' }],
  ['failed PostgreSQL', ({ state }) => { state.postgresState = 'exited 1 2026-01-01T10:02:00Z -' }],
  ['previous application', ({ state, previous }) => { state.application = previous }],
  ['rotation report', ({ state, rotationStatus }) => { state.status = rotationStatus }],
  ['failed provisioner', ({ state }) => { state.status = state.status.replace('exited 0', 'exited 1') }],
  ['provisioning before PostgreSQL', ({ state }) => { state.postgresState = 'running 0 2026-01-01T10:02:02Z -' }],
  ['reversed provisioner times', ({ state }) => { state.status = 'exited 0 2026-01-01T10:02:02Z 2026-01-01T10:02:01Z' }],
  ['host started during provisioning', ({ state }) => { state.applicationState = 'running 0 2026-01-01T10:02:01Z -' }],
  ['host start at provisioner exit', ({ state }) => { state.applicationState = 'running 0 2026-01-01T10:02:02Z -' }],
  ['failed application', ({ state }) => { state.applicationState = 'exited 1 2026-01-01T10:02:03Z -' }],
  ['creation report', ({ state }) => { state.report = report }],
  ['one-off provisioner', ({ state }) => { state.oneOff = provisioner }],
]) {
  test('restore refuses the deploy before reading rows for ' + detail, async t => {
    const fixture = await restoreFixture(t)
    change(fixture)
    refuses(fixture.restore, 'Could not verify reuse of the provided ledger.')
    assert.ok(!fixture.state.script)
    assert.equal(fixture.steps.at(-1), 'scan')
  })
}

for (const [detail, change] of [
  ['the rotation marker', state => { state.result.markers = state.freshMarkers }],
  ['another role', state => { state.result.markers = [{ ...marker, role: 'other' }] }],
  ['a migration changed with the restored file', state => {
    state.bytes = bytes.subarray(0, -1)
    state.result.migrations = [{ ...migration, sha256: createHash('sha256').update(state.bytes).digest('hex') }]
  }],
]) {
  test('restore rejects ' + detail, async t => {
    const { state, restore, steps } = await restoreFixture(t)
    change(state)
    state.log.stderr = state.original
    refuses(restore, 'Could not verify the registration and migration in the provided ledger.')
    assert.deepEqual(steps.slice(-2), ['original', 'scan'])
  })
}

// Run just the browser checks around a mock of the stopped backup and restore.
function restoreBrowser(fixture) {
  const steps = []
  const sessionCookie = randomUUID()
  const raw = randomUUID()
  const passwords = join(config, 'browser-passwords')
  const keys = [1, 2].map(id => ({
    kid: String(id), kty: 'RSA', n: Buffer.alloc(256, id).toString('base64url'), e: 'AQAB',
  }))
  const state = {
    before: { keys }, after: { keys: keys.toReversed() }, status: 200,
    ports: { 8080: '127.0.0.1:31001\n', 9443: '127.0.0.1:31002\n' },
    cookie: randomUUID(), items: [{ recordId: randomUUID() }, { recordId }], ready: true,
    stored: { entry: { value: { recordId }, version: '3' }, connection: 'db_register_business_store_example' },
  }
  const storedEntry = structuredClone(state.stored)
  const response = (body, status = 200) => ({ status, body: Buffer.from(JSON.stringify(body)) })
  const compose = (...args) => {
    steps.push(args.join(' '))
    if (args[0] === 'stop' && state.stopFailure) throw new Error(raw)
    if (state.failure === 'port') throw new Error(raw)
    return state.ports[args[2]]
  }
  const scanLogs = containers => {
    steps.push('scan')
    if (steps.includes('stop') && state.scanFailure) throw new Error('Could not collect all service logs.')
    fixture?.inputs.scanLogs(containers)
  }
  const ledger = {
    restore(inputs) {
      if (inputs.config !== config || inputs.compose !== compose || inputs.scanLogs !== scanLogs) {
        throw new Error('Unexpected restore inputs.')
      }
      steps.push('restore')
      if (fixture) {
        if (state.failure === 'restore') fixture.evidence.fail = 'deploy'
        return fixture.restore()
      }
      if (state.failure === 'restore') throw new Error('Could not deploy the restored ledger fixture.')
    },
    stopRestored: fixture?.stopRestored,
  }
  class Browser {
    cookies = new Map()
    async signIn(path, user, password) {
      if (path !== '/apply/' || user !== 'reference-registrar' || password !== raw || this.cookies.size) throw new Error(raw)
      steps.push('sign in')
      if (state.failure === 'sign in') throw new Error(raw)
      if (state.cookie) this.cookies.set('__Host-registry-session', state.cookie)
    }
    async app(path, { method = 'GET', headers } = {}) {
      if (path === '/api/functions/register-business/__reference-store/' + recordId && method === 'GET'
        && this.cookies.get('__Host-registry-session') === state.cookie) {
        steps.push('store')
        return response(state.stored)
      }
      if (path !== '/registry/businesses/v1/records/businesses' || method !== 'GET'
        || headers['Registry-Access-Profile'] !== 'business-registrar' || this.cookies.get('__Host-registry-session') !== state.cookie) {
        throw new Error(raw)
      }
      steps.push('read')
      if (state.failure === 'read') throw new Error(raw)
      return response({ items: state.items, pageInfo: { nextCursor: null } })
    }
  }
  const context = {
    assert, createPublicKey, issuer, origin, json, jwksDifferences, eventually, served: call => call(), join,
    config, passwords, composeArgs, compose, scanLogs, sessionCookie, recordId, ledger,
    route: '/api/functions/register-business', storedEntry,
    async exchange(url) {
      if (url !== issuer + '/oauth2/jwks') throw new Error(raw)
      steps.push('pin')
      return response(state.before, state.status)
    },
    referenceHost(inputs) {
      if (inputs.config !== config || inputs.composeArgs !== composeArgs) throw new Error(raw)
      steps.push(['host', inputs.appPort, inputs.issuerPort])
      return { Browser, async exchange(url) {
        if (url === origin + '/apply/') {
          steps.push('ready')
          if (state.ready) return { status: 302 }
          state.ready = true
          return { status: 503 }
        }
        if (url !== issuer + '/oauth2/jwks') throw new Error(raw)
        steps.push('compare')
        if (state.failure === 'compare') throw new Error(raw)
        return response(state.after, state.status)
      } }
    },
    readFileSync(path) {
      if (path !== join(passwords, 'REGISTRAR_PASSWORD')) throw new Error(raw)
      steps.push('password')
      return raw
    },
  }
  const start = door.indexOf('async function signInRegistrar(')
  const end = door.indexOf('function registrationRequest()')
  assert.ok(start > 0 && end > start)
  const run = () => runInNewContext(door.slice(start, end) + '\nproveRestoredRegistration(ledger)', { ...context })
  // Keep the restored browser read and the door's final output in the same execution.
  const output = []
  const runProof = () => {
    const tail = door.indexOf('\n', door.indexOf('The original session must still authorize BReg reads'))
    assert.ok(tail > end)
    return runInNewContext('(async () => {\n' + door.slice(start, end) + 'async function proveDoors() {'
      + door.slice(tail) + '\n})()', {
      ...context, providedLedger: true, restoredContainers: undefined, products: {}, forbidden: [],
      registered: { status: 200 }, replay: { status: 200 },
      functionTimeouts: undefined, committedTimeout: undefined, hostFailure: undefined, journalRecovery: undefined,
      console: { log() { output.push('proof') }, error(...args) { output.push(...args) } },
    })
  }
  return { state, sessionCookie, steps, run, runProof, output }
}

test('restored shutdown accepts benign catalog stderr and reads replacement logs before proof output', async t => {
  const fixture = await restoreFixture(t)
  const { runProof, output } = restoreBrowser(fixture)
  await runProof()
  assert.deepEqual(fixture.steps.slice(-5), ['running', 'list', 'application', 'postgres', 'provisioner'])
  assert.ok(isDeepStrictEqual(output, ['proof']))
})

test('restore refuses the original password on successful catalog stderr with clean service logs', async t => {
  const fixture = await restoreFixture(t)
  fixture.catalog.stderr = fixture.state.original
  const { runProof, output } = restoreBrowser(fixture)
  const error = await runProof().then(() => undefined, error => error)
  assert.ok(fixture.steps.includes('catalog') && !fixture.steps.includes('deploy'))
  assert.deepEqual(fixture.steps.slice(-5), ['running', 'list', 'application', 'postgres', 'provisioner'])
  assert.ok(error?.message === 'Could not verify the restored ledger catalog.' && !error.cause && Object.keys(error).length === 0)
  assert.ok(output.length === 0)
})

for (const stream of ['stdout', 'stderr']) {
  test('restore refuses a password on otherwise ignored archive ' + stream + ' with clean service logs', async t => {
    const fixture = await restoreFixture(t)
    const { evidence, steps, state } = fixture
    const archive = evidence.archive
    let injected = false
    evidence.archive = (command, args) => {
      const result = archive(command, args)
      if (steps.at(-1) === 'compare issuer-secrets' && result.status === 0) {
        result[stream] = state.rotated
        injected = true
      }
      return result
    }
    const { runProof, output } = restoreBrowser(fixture)
    const error = await runProof().then(() => undefined, error => error)
    assert.ok(injected && !steps.includes('deploy'))
    assert.ok(error?.message === volumeFailure && !error.cause && Object.keys(error).length === 0)
    assert.ok(output.length === 0)
  })
}

test('restored shutdown refuses a partial Compose listing that omits a stopped project member', async t => {
  const fixture = await restoreFixture(t)
  const { evidence, stopRestored } = fixture
  fixture.stopRestored = compose => {
    const containers = stopRestored(compose)
    evidence.logIds = [evidence.id, provisioner]
    return containers
  }
  const { runProof, output } = restoreBrowser(fixture)
  const error = await runProof().then(() => undefined, error => error)
  assert.ok(error?.message === 'Could not collect all service logs.' && !error.cause && Object.keys(error).length === 0)
  assert.deepEqual(output, [])
  checkFailedExit(fixture)
})

for (const [failures, message] of [
  [['stop'], stopRefusal('run Compose stop')],
  [['scan'], 'Could not collect all service logs.'],
  [['stop', 'scan'], stopRefusal('run Compose stop')],
  [['read', 'stop', 'scan'], 'Could not read the original Record after restore.'],
  [['restore', 'scan'], 'Could not deploy the restored ledger fixture.'],
]) {
  test('final shutdown withholds the receipt and cleans the owned project on failure of ' + failures.join(' and '), async t => {
    const fixture = await restoreFixture(t)
    const { state, steps, runProof, output } = restoreBrowser(fixture)
    state.failure = failures[0]
    state.stopFailure = failures.includes('stop')
    state.scanFailure = failures.includes('scan')
    const error = await runProof().then(() => undefined, error => error)
    checkFailedExit(fixture, undefined, error ? 37 : 0)
    assert.ok(error?.message === message && !error.cause && Object.keys(error).length === 0)
    const last = steps.indexOf(state.failure === 'restore' ? 'restore' : 'read')
    assert.ok(last >= 0 && steps.indexOf('stop') > last && steps.lastIndexOf('scan') > steps.indexOf('stop'))
    assert.deepEqual(output, state.scanFailure && failures.length > 1 ? ['The final ledger log scan also failed.'] : [])
  })
}

test('browser recovery pins keys, resolves both ports after restore and reads the original Record with a fresh sign-in', async () => {
  const { state, steps, run } = restoreBrowser()
  state.ready = false
  await run()
  assert.deepEqual(steps, ['pin', 'restore', 'port edge 8080', 'port edge 9443', ['host', 31001, 31002],
    'ready', 'ready', 'compare', 'password', 'sign in', 'read', 'store'])
})

test('browser recovery refuses a restored store entry that differs from the one read before the backup', async () => {
  const { state, steps, run } = restoreBrowser()
  for (const stored of [
    { ...state.stored, entry: null },
    { ...state.stored, entry: { ...state.stored.entry, version: '4' } },
    { ...state.stored, connection: 'db_register_business__store_example' },
  ]) {
    state.stored = stored
    await assert.rejects(run(), { message: /^The restored store must keep the entry and its version\./u })
    assert.equal(steps.at(-1), 'store')
  }
})

test('browser recovery preserves a failed ledger restore and never contacts the replacement', async () => {
  const { state, steps, run } = restoreBrowser()
  state.failure = 'restore'
  await assert.rejects(run(), { message: 'Could not deploy the restored ledger fixture.' })
  assert.deepEqual(steps, ['pin', 'restore'])
})

test('browser recovery keeps Compose, issuer, sign-in and lookup errors private', async () => {
  for (const [failure, message] of [
    ['port', 'Could not open the restored reference host.'],
    ['compare', 'Could not read the issuer signing keys.'],
    ['sign in', 'Could not sign in a fresh registrar after restore.'],
    ['read', 'Could not read the original Record after restore.'],
  ]) {
    const { state, run } = restoreBrowser()
    state.failure = failure
    await assert.rejects(run(), error => error.message === message && !error.cause)
  }
})

test('browser recovery refuses missing, malformed or duplicate issuer keys on either side privately', async () => {
  for (const side of ['before', 'after']) {
    const { state, steps, run } = restoreBrowser()
    const [key] = state.before.keys
    for (const document of [null, {}, { keys: [] }, { keys: [null] }, { keys: [key, key] },
      { keys: [{ ...key, kid: ' ' }] }, { keys: [{ kid: '1' }] }, { keys: [{ ...key, n: '' }] },
      { keys: [{ ...key, e: '' }] }, { keys: [{ ...key, n: key.n + '!' }] }]) {
      steps.length = 0
      state[side] = document
      await assert.rejects(run(), error => error.message === 'Could not read the issuer signing keys.' && !error.cause)
      assert.equal(steps.includes('restore'), side === 'after')
      assert.ok(!steps.includes('sign in'))
    }
  }
})

test('browser recovery rejects a failed key request and changed key material before sign-in', async () => {
  const { state, steps, run } = restoreBrowser()
  state.status = 503
  await assert.rejects(run(), { message: 'Could not read the issuer signing keys.' })
  assert.deepEqual(steps, ['pin'])
  state.status = 200
  state.after.keys[0] = { ...state.after.keys[0], n: state.before.keys[0].n }
  await assert.rejects(run(), error => error.message === 'The issuer signing keys changed during restore.' && !error.cause)
  assert.equal(steps.at(-1), 'compare')
})

test('browser recovery rejects absent, non-loopback or invalid edge mappings before opening the host', async () => {
  for (const port of [8080, 9443]) {
    for (const mapping of ['', '0.0.0.0:31001', '127.0.0.1:0', '127.0.0.1:65536', '127.0.0.1:123\n127.0.0.1:456',
      '127.0.0.1:8443', '127.0.0.1:9443']) {
      const { state, steps, run } = restoreBrowser()
      state.ports[port] = mapping
      await assert.rejects(run(), error => error.message === 'Could not open the restored reference host.' && !error.cause)
      assert.equal(steps.at(-1), 'port edge ' + port)
    }
  }
})

test('browser recovery needs distinct application and issuer bindings', async () => {
  const { state, steps, run } = restoreBrowser()
  state.ports[9443] = state.ports[8080]
  await assert.rejects(run(), { message: 'Could not open the restored reference host.' })
  assert.equal(steps.at(-1), 'port edge 9443')
})

test('browser recovery refuses a missing or stale session before reading BReg', async () => {
  const { state, sessionCookie, steps, run } = restoreBrowser()
  for (const cookie of [undefined, sessionCookie]) {
    state.cookie = cookie
    await assert.rejects(run(), error => error.message === 'Could not sign in a fresh registrar after restore.' && !error.cause)
    assert.equal(steps.at(-1), 'sign in')
  }
})

test('browser recovery cannot substitute another registration or a failed BReg read', async () => {
  const { state, steps, run } = restoreBrowser()
  for (const items of [[], [{ recordId: randomUUID() }], null]) {
    state.items = items
    await assert.rejects(run(), error => error.message === 'Could not read the original Record after restore.' && !error.cause)
    assert.equal(steps.at(-1), 'read')
  }
})

const sibling = 'db_sibling_ledger_cf0125325ad0e44f'
const siblingRole = 'rw_sibling_ledger_cf0125325ad0e44f'
const siblingReport = report.replace(database, sibling).replace(role, siblingRole)
const targets = ['business', 'postgres', sibling]

test('rendering the last mapping against the sibling keeps the provided inputs and reads the original ledger again', t => {
  const { inputs, state, check } = fixture(t)
  fs.readFileSync.mock.restore()
  const scratch = fs.mkdtempSync(join(tmpdir(), 'ledger-switch-'))
  t.after(() => fs.rmSync(scratch, { recursive: true }))
  const input = join(scratch, 'input')
  const directory = join(input, 'connection-credentials')
  const mapping = join(input, 'connections.yaml')
  const overlay = join(input, 'connections.compose.json')
  const credential = join(directory, 'connection-ledger')
  inputs.bundle = join(scratch, 'bundle')
  fs.mkdirSync(join(inputs.bundle, 'migrations/ledger'), { recursive: true })
  fs.writeFileSync(join(inputs.bundle, 'migrations/ledger', name), bytes)
  const exported = join(inputs.bundle, 'manifest.json')
  fs.writeFileSync(exported, JSON.stringify({ ...manifest, functions: [{ connections: [{ name: 'ledger', kind: 'postgres' }] }] }))
  // A REFERENCE_CONFIG stand-in as the guide makes it, whatever the umask.
  fs.mkdirSync(input, { mode: 0o700 })
  fs.writeFileSync(mapping, JSON.stringify({
    apiVersion: 'id.registrystack.org/formats/platform/connections/v1alpha1',
    kind: 'PlatformConnectionsConfig', connections: { ledger: { provided: true } },
  }))
  const renderer = fileURLToPath(new URL('../render-connections.py', import.meta.url))
  const provided = spawnSync('python3', ['-B', renderer, '--manifest', exported, '--mapping', mapping,
    '--credential-directory', directory], { encoding: 'utf8', timeout: 60_000 })
  assert.ok(provided.status === 0 && !provided.stderr)
  fs.writeFileSync(overlay, provided.stdout)
  fs.writeFileSync(join(directory, 'connection-sibling.json'), JSON.stringify({
    user: siblingRole, password: randomBytes(32).toString('base64url'),
  }), { mode: 0o600 })
  const snapshot = () => [mapping, overlay, credential].map(path => fs.readFileSync(path))
  const original = snapshot()
  const { verifyRetention } = check()
  const firstRead = state.script
  state.application = 'e'.repeat(64)
  let mapped
  state.renderMapped = (args, options) => {
    const result = spawnSync('python3', args, options)
    mapped = JSON.parse(result.stdout)
    state.script = undefined
    return result
  }
  verifyRetention(input, state.application)
  assert.ok(isDeepStrictEqual(snapshot(), original))
  assert.ok(!Object.hasOwn(mapped.services, 'connections-provision'))
  const mappedFile = mapped.configs['connection-ledger'].file
  assert.ok(mappedFile.startsWith(join(input, 'connection-mappings', 'connection-ledger.')))
  assert.ok(JSON.parse(fs.readFileSync(mappedFile, 'utf8')).database === sibling)
  assert.ok(mapped.services.application.volumes.some(mount => mount.source === join(directory, 'connection-sibling.json')
    && mount.target === '/run/secrets/functions/connection-ledger'))
  assert.ok(state.script === firstRead)
})

test('retention rejects an inexact warning, a provisioner or lost ledger evidence without exposing output', t => {
  const { state, check } = fixture(t)
  const { verifyRetention } = check()
  const warning = 'render-connections: warning: connection ledger is no longer provided. '
    + `Its database ${database} and role ${role} are kept in PostgreSQL. Nothing was dropped. `
    + 'Back up or drop the database yourself, then delete connection-ledger from the credential directory to stop this warning.\n'
  const mapped = {
    services: { application: {}, 'connection-ledger': {} },
    configs: { 'connection-ledger': { file: join(config, 'connection-mappings/connection-ledger.json') } },
  }
  state.mappingFiles = new Map([[mapped.configs['connection-ledger'].file, JSON.stringify({ database: sibling })]])
  const result = { status: 0, stdout: JSON.stringify(mapped), stderr: warning }
  state.renderMapped = () => result
  t.mock.method(fs, 'writeFileSync', (path, _data, options) => {
    if (path.startsWith(config) || options.flag !== 'wx') throw new Error('Unexpected mapping write')
  })
  const verify = () => verifyRetention(config, state.application)
  verify()
  const failure = 'Could not verify retention of the provided ledger.'
  for (const stderr of ['', warning.replace(database, sibling), warning.replace(role, siblingRole), warning + randomUUID()]) {
    result.stderr = stderr
    refuses(verify, failure)
  }
  result.stderr = warning
  result.status = 1
  refuses(verify, failure)
  result.status = 0
  result.stdout = randomUUID()
  refuses(verify, failure)
  const password = randomUUID()
  state.passwords.add(password)
  result.stdout = JSON.stringify({ ...mapped, password })
  refuses(verify, failure)
  result.stdout = JSON.stringify({ ...mapped, services: { ...mapped.services, 'connections-provision': {} } })
  refuses(verify, failure)
  result.stdout = JSON.stringify(mapped)
  for (const rows of [{ markers: [], migrations: [migration] }, { markers: [marker], migrations: [] }]) {
    state.result = rows
    refuses(verify, 'Could not verify the registration and migration in the provided ledger.')
  }
})

function isolationFixture(t) {
  const files = new Map()
  const state = { report: siblingReport }
  t.mock.method(fs, 'writeFileSync', (path, data, options) => {
    if (path === '/ledger-comparisons' && options.flag === appendExisting) {
      state.comparison = JSON.parse(data)[0]
      return
    }
    if (options.mode !== 0o600 || options.flag !== 'wx') throw new Error('Unsafe fixture file')
    files.set(path, JSON.parse(data))
  })
  t.mock.method(childProcess, 'spawnSync', (command, args, { input }) => {
    if (command !== 'docker') throw new Error('Unexpected tool')
    if (isDeepStrictEqual(args, [...composeArgs, 'run', '-T', '--no-deps', '--pull', 'never',
      '--volume', '/input/sibling.json:/run/provision/manifest.json:ro',
      '--volume', '/input/connection-credentials/connection-sibling.json:/run/provision/credentials/connection-ledger:ro',
      'connections-provision', 'rstack-dev', 'hosted-service-provision', '--manifest', '/run/provision/manifest.json',
      '--provided', 'ledger', '--admin-url-file', '/run/provision/admin-database-url',
      '--ca-file', '/run/provision/postgres-ca.pem', '--credential-directory', '/run/provision/credentials'])) {
      const { password } = files.get('/input/connection-credentials/connection-sibling.json')
      if (state.comparison !== password) throw new Error('Missing sibling comparison')
      const stderr = state.leak ? password : ''
      return { status: 0, stdout: state.report, stderr }
    }
    if (isDeepStrictEqual(args, ['exec', '-i', '--workdir', '/app', applicationContainer,
      '/usr/local/bin/node', '--input-type=commonjs', '-'])) {
      state.script = input
      return { status: state.status ?? 0, stdout: 'ok', stderr: randomUUID() }
    }
    throw new Error('Unexpected Docker invocation')
  })
  const passwords = new Set()
  return { files, state, check: () => proveLedgerIsolation({ config, composeArgs, applicationContainer, manifest, passwords }) }
}

test('the sibling provisioner cannot emit its generated password before the next scan', t => {
  const { state, check } = isolationFixture(t)
  state.leak = true
  refuses(check, 'Could not provision the sibling function database.')
  assert.ok(!state.script)
})

test('only a separate successful provisioner run can supply the sibling without changing the ledger mapping', t => {
  const { files, state, check } = isolationFixture(t)
  const created = state.report
  for (const output of [report, '', randomUUID()]) {
    state.report = output
    refuses(check, 'Could not provision the sibling function database.')
    assert.ok(!state.script)
  }
  state.report = created
  state.status = 1
  refuses(check, 'Could not verify ledger database isolation.')
  assert.equal(files.size, 2)
  assert.deepEqual(files.get('/input/sibling.json'), { ...manifest, serviceId: 'sibling' })
  const credential = files.get('/input/connection-credentials/connection-sibling.json')
  assert.ok(credential.user === siblingRole && /^[a-zA-Z0-9_-]{43,128}$/u.test(credential.password))
  assert.ok(!state.script.includes(credential.password))
})

test('fresh verified ledger sessions require existing targets and the expected HBA and CONNECT refusals', async t => {
  const { state, check } = isolationFixture(t)
  check()
  const ca = randomUUID()
  const password = randomUUID()
  async function run({ missing, target, code } = {}) {
    const opened = []
    let closed = 0
    class Client {
      constructor(options) {
        this.db = options.database
        opened.push(this.db)
        if (options.user !== role || options.password !== password || options.host !== 'connection-ledger'
          || options.port !== 15432 || options.ssl.ca !== ca || !options.ssl.rejectUnauthorized
          || options.ssl.checkServerIdentity('connection-ledger', {}) !== 'postgres') throw new Error('Invalid connection')
      }
      async connect() {
        if (this.db === target) {
          if (!code) return
          throw Object.assign(new Error(password), { code })
        }
        if (this.db === database) return
        if (this.db === sibling) throw Object.assign(new Error('permission denied for database'), { code: '42501' })
        throw Object.assign(new Error('pg_hba.conf rejects connection for host'), { code: '28000' })
      }
      async query(sql, params) {
        if (this.db !== database || !/FROM pg_database WHERE datallowconn AND datname = ANY\(\$1\)/u.test(sql)
          || !isDeepStrictEqual([...params[0]], targets)) throw new Error('Unexpected query')
        return { rows: targets.filter(name => name !== missing).map(datname => ({ datname })) }
      }
      async end() { closed++ }
    }
    const process = { stdout: { write(value) { process.output = value } } }
    await runProbe(state.script, Client, process, { user: role, password, ca })
    assert.equal(closed, opened.length)
    if (target || missing) {
      assert.equal(process.exitCode, 1)
      assert.ok(!process.output)
    } else {
      assert.equal(process.exitCode, undefined)
      assert.ok(process.output === 'ok')
      assert.deepEqual(opened, [database, ...targets])
    }
  }
  await run()
  await run({ target: database, code: '28000' })
  for (const target of targets) {
    await run({ missing: target })
    for (const code of [undefined, '3D000', '28P01', '28000', '42501', 'ECONNREFUSED', 'ERR_TLS_CERT_ALTNAME_INVALID']) {
      await run({ target, code })
    }
  }
})
