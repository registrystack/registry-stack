import assert from 'node:assert/strict'
import childProcess, { spawnSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import fs, { readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { isDeepStrictEqual } from 'node:util'
import { runInNewContext } from 'node:vm'
import { checkLedgerLogs, checkLedgerOutput, prepareLedgerComparisons } from './ledger-logs.mjs'
import { eventually } from './live-function-faults.mjs'
import { functionStreamLogsMatch } from './live-function-streams.mjs'

const runner = readFileSync(new URL('run-reference.sh', import.meta.url), 'utf8')
const door = readFileSync(new URL('door-proof.mjs', import.meta.url), 'utf8')
const proofEnd = door.indexOf('\n}\n\nconst proofResult')
const cleanup = runner.slice(runner.indexOf('cleanup() {'), runner.indexOf('trap cleanup EXIT') + 'trap cleanup EXIT'.length)

// The BReg profile keeps the output of its start private. Only a fixed message may say why it failed.
const startupCause = runner.slice(runner.indexOf('startup_cause() {'), runner.indexOf('prepare_candidate_images() {'))

// Exercise the runner's EXIT trap without touching Compose, inputs or receipts.
function run({ profile = 'breg', claim = false, status = 0, scan = 0, startup = false }) {
  const start = runner.split('bash "$recipe/stage-runtime.sh" "$REFERENCE_CONFIG" casework; fi\n')[1]
    .split('\nif "$candidate" || [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then')[0]
  const script = [
    'phase() { if [[ "$1" == "finalize checked receipt" ]]; then printf "finalize\\n" >&2; fi; }',
    'stop_browser_edge() { :; }',
    'bash() { :; }',
    'sudo() { :; }',
    'python3() { :; }',
    'docker() { :; }',
    'node() {',
    '  if [[ "$1" == /recipe/tests/provided-ledger.mjs ]]; then return 0; fi',
    '  [[ "$1" == /recipe/tests/ledger-logs.mjs ]] || exit 99; printf "scan\\n" >&2; return "$scan"',
    '}',
    'exec 3>&2',
    'teardown() { printf "down\\n" >&3; }',
    'failed_up() { printf "private startup output\\n" >&2; return 17; }',
    'diagnose() {',
    '  if [[ "$1" == logs ]]; then printf "raw logs\\n"',
    '  elif [[ "$original" != 0 ]]; then printf "private failure\\n" >&2; return 2',
    '  else printf "service state\\n"; fi',
    '}',
    'recipe=/recipe scratch=/scratch RSTACK_DEV_STATE_DIR=/dev/null REFERENCE_CONFIG=/input project=proof',
    'candidate=true standard=false mounted_journal=false REFERENCE_UID=1 REFERENCE_GID=1 proof_path=/dev/null receipt=/dev/null',
    'down=(teardown) compose=(diagnose) up=(failed_up)',
    cleanup, startupCause, startup ? start : 'exit "$original"',
  ].join('\n')
  return spawnSync('/bin/bash', ['--norc', '-euo', 'pipefail', '-c', script], {
    encoding: 'utf8', env: { PATH: '/nonexistent', profile, claim: String(claim), original: String(status), scan: String(scan) },
  })
}

test('the provided proof checks logs before teardown and preserves earlier failures', () => {
  for (const [status, scan, expected] of [[0, 0, 0], [0, 1, 1], [37, 0, 37], [37, 1, 37]]) {
    const result = run({ status, scan })
    assert.ok(result.stderr.includes('scan\ndown\n'))
    assert.equal(result.stderr.includes('finalize\n'), expected === 0)
    assert.equal(result.status, expected)
    assert.equal(result.stdout.length, 0)
  }
})

test('failed startup keeps service diagnostics without dumping logs', () => {
  const result = run({ startup: true })
  assert.equal(result.status, 17)
  const output = result.stdout + result.stderr
  assert.ok(output.includes('service state') && output.includes('Compose gave no known cause.'))
  assert.ok(!output.includes('raw logs') && !output.includes('private startup output'))
  assert.ok(output.includes('scan\ndown\n'))
})

test('a failed diagnostic preserves the startup failure and keeps stderr private', () => {
  const result = run({ startup: true, status: 17 })
  assert.equal(result.status, 17)
  assert.ok(!result.stderr.includes('private failure') && result.stderr.includes('scan\ndown\n'))
})

test('claim and Casework keep their startup diagnostics and skip the ledger scan', () => {
  for (const options of [{ claim: true }, { profile: 'casework' }]) {
    const result = run({ ...options, startup: true })
    assert.equal(result.status, 1)
    assert.ok(result.stdout.includes('raw logs'))
    assert.ok(!result.stderr.includes('scan') && result.stderr.includes('down'))
  }
})

const schemas = ['configdb', 'entitydb', 'runtime_transient', 'runtime_persistent']
const setupJobs = [...schemas, 'rehearse', 'test', 'package', 'bootstrap', 'provision', 'apply']
const allJobs = [...setupJobs, 'probe', 'retry']
const packageDigest = 'sha256:' + 'c'.repeat(64)

test('a failed start names its cause and no part of the private output', () => {
  for (const [line, cause] of [
    ['Error response from daemon: Get "https://registry-1.docker.io/v2/": toomanyrequests: limit', 'Compose could not get an image.'],
    ['Error response from daemon: Get "https://auth.docker.io/token": dial tcp: i/o timeout', 'Compose could not get an image.'],
    ['Error response from daemon: failed to resolve reference "docker.io/envoyproxy/envoy"', 'Compose could not get an image.'],
    ['Bind for 127.0.0.1:8443 failed: port is already allocated', 'Compose could not publish a port that is in use.'],
    ['failed to create network proof_edge: invalid pool request: Pool overlaps with other one', 'Compose could not create a network.'],
    ['dependency failed to start: container proof-breg-1 is unhealthy', 'A container ended or did not become healthy.'],
    ['container proof-session-1 exited (1)', 'A container ended or did not become healthy.'],
    ['application not healthy: context deadline exceeded', 'The containers did not become ready in time.'],
    ['something new', 'Compose gave no known cause.'],
  ]) {
    const output = 'private-canary\n' + line + '\nprivate-canary\n'
    const result = spawnSync('/bin/bash', ['--norc', '-euo', 'pipefail', '-c', startupCause + 'startup_cause "$1"', 'cause', output], { encoding: 'utf8' })
    assert.deepEqual([result.status, result.stdout, result.stderr], [0, cause + '\n', ''], line)
  }
})

test('a support image that the registry refuses stops the run and is named', () => {
  const start = runner.indexOf('pull_support_images() {')
  const source = runner.slice(start, runner.indexOf('\n}\n', start) + 3)
  const refuse = runner.slice(runner.indexOf('refuse() {'), runner.indexOf('candidate=false'))
  const model = JSON.stringify({ services: {
    application: { image: 'built:latest', build: {} },
    edge: { image: 'envoy@sha256:' + 'a'.repeat(64) },
    postgres: { image: 'postgres@sha256:' + 'b'.repeat(64) },
    egress: { image: 'refused@sha256:' + 'c'.repeat(64) },
  } })
  const pull = refused => spawnSync('/bin/bash', ['--norc', '-euo', 'pipefail', '-c', [
    refuse, 'compose=(render)', 'render() { printf "%s" "$MODEL"; }',
    'docker() {',
    '  case "$*" in',
    '    "image inspect postgres@"*) return 0 ;;',
    '    "image inspect "*) return 1 ;;',
    '    "pull --quiet refused@"*) [[ "$REFUSED" == no ]] ;;',
    '    "pull --quiet envoy@"*) printf "%s\\n" "$3" >&2 ;;',
    '    *) exit 98 ;;',
    '  esac',
    '}', source, 'pull_support_images', 'printf "all present\\n"',
  ].join('\n')], { encoding: 'utf8', env: { ...process.env, MODEL: model, REFUSED: refused } })
  const present = pull('no')
  assert.deepEqual([present.status, present.stdout, present.stderr], [0, 'all present\n', 'envoy@sha256:' + 'a'.repeat(64) + '\n'])
  const refused = pull('yes')
  assert.notEqual(refused.status, 0)
  assert.equal(refused.stdout, '')
  assert.match(refused.stderr, /Could not pull the support image refused@sha256:c{64}\./u)
})

function schemaFile(input, schema) {
  return join(input, 'postgres/schema', schema.replace(/db$/u, '') + '.sql')
}

// Execute the runner's command arrays, setup, readiness loop and EXIT trap.
// FD 3 records the fake Compose inventory independently of both terminal streams.
function runJobs(t, { candidate = false, fail = '', scan = 0, exhaust = false, malformed = false } = {}) {
  const scratch = fs.mkdtempSync(join(tmpdir(), 'ledger jobs-'))
  t.after(() => fs.rmSync(scratch, { recursive: true }))
  const input = join(scratch, 'input')
  fs.mkdirSync(join(input, 'postgres/schema'), { recursive: true })
  fs.mkdirSync(join(scratch, 'rehearsal'))
  const marker = randomUUID()
  const slice = (from, to) => {
    const start = runner.indexOf(from)
    const end = runner.indexOf(to, start)
    assert.ok(start >= 0 && end > start)
    return runner.slice(start, end)
  }
  const script = [
    slice('refuse() {', 'candidate=false'),
    'read -r marker',
    'recipe=/recipe RSTACK_DEV_STATE_DIR=/dev/null project=proof preview=/preview app_mapping=app',
    'profile=breg claim=false mounted_journal=false REFERENCE_UID=1 REFERENCE_GID=1',
    'proof_path=/dev/null receipt="$scratch/receipt" retry=false',
    'compose_files=(base "$REFERENCE_CONFIG/connections.compose.json")',
    'compose=(simulate compose --file base --file "${compose_files[1]}") CANDIDATE_BREG_ADMIN_DIR=',
    'if "$candidate"; then CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/admin"; fi',
    'stop_browser_edge() { :; }',
    'bash() { :; }',
    'sudo() { :; }',
    'python3() { :; }',
    'docker() { [[ "$1" == ps || "$1" == volume || "$1" == network ]] || exit 98; }',
    'install() { [[ "$*" == "-d $scratch/rehearsal" ]]; }',
    'cat() { /bin/cat "$@"; }',
    'jq() { /usr/bin/jq "$@"; }',
    'node() {',
    '  if [[ "$1" == /recipe/tests/provided-ledger.mjs ]]; then return 0; fi',
    '  [[ "$*" == "/recipe/tests/ledger-logs.mjs $REFERENCE_CONFIG ${compose[*]:1}" ]] || exit 99',
    '  printf "scan\\n" >&3; return "$scan"',
    '}',
    'curl() { if [[ "$*" == */session/me ]]; then printf 401; else printf 302; fi; }',
    'timeout() { shift 2; "$@"; }',
    'sleep() { retry=true; SECONDS=$((SECONDS + 100)); }',
    'simulate() {',
    '  local job source',
    '  shift "$((${#compose[@]} - 1))"',
    '  case "$1" in',
    '    --profile) [[ "$*" == *" down "* ]] || exit 98; printf "down\\n" >&3; return ;;',
    '    up|exec)',
    '      if [[ "$1" == up ]]; then [[ "$*" == *" postgres" ]] || exit 98; else cat >/dev/null; fi',
    '      printf "%s stdout %s\\n" "$1" "$marker"; printf "%s stderr %s\\n" "$1" "$marker" >&2; return ;;',
    '    run) ;;',
    '    *) exit 98 ;;',
    '  esac',
    '  case "$* " in',
    '    *" --entrypoint cat thunderid-setup "*) job=${!#}; job=${job#dbscripts/}; job=${job%/postgres.sql} ;;',
    '    *":/run/rehearsal "*" breg-admin provision "*) job=rehearse ;;',
    '    *" breg-admin test "*) job=test ;;',
    '    *" breg-admin package "*) job=package ;;',
    '    *" thunderid-setup "*) job=bootstrap ;;',
    '    *" breg-admin provision "*) job=provision ;;',
    '    *" breg-admin apply "*) job=apply ;;',
    '    *" --no-deps issuer-ready node --input-type=module - breg ")',
    '      source=$(cat)',
    '      [[ "$source" == *"/ready"* && "$source" == *"fetch(url,"* && "$source" == *"response.status !== 200"* ]] || exit 97',
    '      if "$retry"; then job=retry; else job=probe; fi ;;',
    '    *) exit 96 ;;',
    '  esac',
    '  printf "%s\\t%s\\t%s\\n" "$job" "$CANDIDATE_BREG_ADMIN_DIR" "$*" >&3',
    '  printf "%s stderr %s\\n" "$job" "$marker" >&2',
    '  if [[ "$job" == "$fail" ]]; then printf "%s stdout %s\\n" "$job" "$marker"; return 37; fi',
    '  case "$job" in',
    '    configdb|entitydb|runtime_*) printf "schema %s\\n\\n" "$job" ;;',
    '    package)',
    '      [[ $(<"$scratch/rehearsal/receipt.json") == receipt ]] || exit 95',
    '      printf "%s\\n" "$package_json" ;;',
    '    *) printf "%s stdout %s\\n" "$job" "$marker" ;;',
    '  esac',
    '  if [[ "$job" == test ]]; then printf receipt >"$scratch/rehearsal/receipt.json"; fi',
    '  if [[ "$job" == probe ]]; then return 1; fi',
    '  if [[ "$job" == retry ]] && "$exhaust"; then return 124; fi',
    '}',
    cleanup,
    slice('# No Compose resources exist', 'if "$claim"; then'),
    slice('for schema in config:', 'cp -R "$scratch/rehearsal/build/package"'),
    slice('sudo -n chown -R 10001:10001 "$REFERENCE_CONFIG/thunderid/"', 'bash "$recipe/stage-runtime.sh"'),
    slice('serving_ready() {', 'if [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]'),
  ].join('\n')
  // An array reaches jq's type error, which can quote the offending input.
  const packageJson = JSON.stringify({ packageDigest: malformed ? ['excerpt'] : packageDigest })
  const result = spawnSync('/bin/bash', ['--norc', '-euo', 'pipefail', '-c', script], {
    encoding: 'utf8', timeout: 60_000, stdio: ['pipe', 'pipe', 'pipe', 'pipe'], input: marker + '\n',
    env: { PATH: '/nonexistent', scratch, REFERENCE_CONFIG: input, candidate: String(candidate), fail,
      scan: String(scan), exhaust: String(exhaust), package_json: packageJson },
  })
  const events = result.output[3].trim().split('\n')
  assert.ok(isDeepStrictEqual(events.splice(-2), ['scan', 'down']))
  const jobs = events.map((line, index) => {
    const [name, admin, args] = line.split('\t')
    return { name, admin, args, id: (index + 1).toString(16).padStart(12, '0'), removed: / --rm(?:=true)? /u.test(args) }
  })
  const output = result.stdout + result.stderr
  // Only fixed job names and stream labels may reach an assertion diff.
  const exposed = [...allJobs, 'up', 'exec'].flatMap(name => ['stdout', 'stderr'].map(stream => name + ' ' + stream))
    .filter(label => output.includes(label + ' ' + marker))
  if (output.includes(marker) && !exposed.length) exposed.push('unknown')
  if (output.includes(packageJson) || schemas.some(schema => output.includes('schema ' + schema))) exposed.push('payload')
  if (schemas.includes(fail) || fail === 'package' || malformed) {
    const file = schemas.includes(fail) ? schemaFile(input, fail) : join(scratch, 'package.json')
    if (fs.existsSync(file) && fs.statSync(file).size) exposed.push('retained output')
  }
  const setupFailures = result.stderr.split('\n').filter(line => line.startsWith('BReg '))
  return { input, jobs, status: result.status, exposed, setupFailures, parserError: /jq:|parse error|excerpt/u.test(output) }
}

for (const candidate of [false, true]) {
  const mode = candidate ? 'candidate' : 'local'
  test(`${mode} BReg setup preserves SQL, rehearsal receipt, digest and retry stdin`, t => {
    const { input, jobs, status } = runJobs(t, { candidate })
    assert.equal(status, 0)
    assert.ok(isDeepStrictEqual(jobs.map(job => job.name), allJobs))
    for (const [index, { admin, args }] of jobs.entries()) {
      assert.ok(args.includes(' -T ') && args.includes(' --pull never ') === candidate)
      const rehearsal = index >= 4 && index <= 6
      if (candidate) assert.ok(admin === join(input, rehearsal ? 'breg/rehearsal' : 'breg/admin'))
      else assert.equal(args.includes(input + '/breg/rehearsal:/run/breg:ro'), rehearsal)
    }
    for (const schema of schemas) {
      assert.ok(readFileSync(schemaFile(input, schema), 'utf8') === 'schema ' + schema + '\n\n')
    }
    assert.ok(jobs[5].args.includes('--output /run/rehearsal/receipt.json'))
    assert.ok(jobs[6].args.includes('--test-receipt /run/rehearsal/receipt.json'))
    assert.ok(jobs[9].args.includes('--expected-digest ' + packageDigest))
  })

  test(`${mode} BReg keeps every stopped setup and readiness job until the ledger scan`, t => {
    const { jobs, status } = runJobs(t, { candidate })
    assert.equal(status, 0)
    assert.ok(isDeepStrictEqual(jobs.map(job => job.name), allJobs))
    const { listing, check } = fixture(t)
    for (const job of jobs) {
      if (!job.removed) listing.stdout += '\n' + job.id
    }
    check(jobs.map(job => job.id))
  })

  test(`${mode} BReg setup and readiness diagnostics stay off both terminal streams`, t => {
    const result = runJobs(t, { candidate })
    assert.equal(result.status, 0)
    assert.deepEqual(result.exposed, [])
    assert.equal(result.setupFailures.length, 0)
  })

  test(`${mode} BReg names the failed command within each setup phase`, t => {
    for (const [fail, expected] of [
      ['rehearse', 'BReg rehearsal provision failed.'],
      ['test', 'BReg rehearsal test failed.'],
      ['provision', 'BReg serving provision failed.'],
      ['apply', 'BReg serving apply failed.'],
    ]) {
      const result = runJobs(t, { candidate, fail, scan: 1 })
      assert.equal(result.status, 37, fail)
      assert.deepEqual(result.exposed, [])
      assert.ok(isDeepStrictEqual(result.setupFailures, [expected]), fail)
    }
  })
}

test('failed setup retains logs privately and preserves its status when the EXIT scan fails', t => {
  const failures = []
  for (const [index, fail] of setupJobs.entries()) {
    const result = runJobs(t, { fail, scan: 1 })
    assert.equal(result.status, 37, fail)
    assert.ok(isDeepStrictEqual(result.jobs.map(job => job.name), setupJobs.slice(0, index + 1)))
    if (result.jobs.at(-1).removed) failures.push(fail + ' removed')
    if (result.exposed.includes('retained output')) failures.push(fail + ' retained output')
    if (result.exposed.some(label => label.startsWith(fail + ' ') || label === 'unknown')) failures.push(fail + ' diagnostic')
  }
  assert.deepEqual(failures, [])
})

test('a malformed package fails without a parser excerpt', t => {
  const result = runJobs(t, { malformed: true })
  assert.ok(result.status > 0 && result.jobs.at(-1).name === 'package')
  assert.equal(result.parserError, false)
  assert.deepEqual(result.exposed, [])
})

test('readiness exhaustion after a rejected probe and timeout stays private', t => {
  const result = runJobs(t, { exhaust: true })
  assert.equal(result.status, 1)
  assert.ok(isDeepStrictEqual(result.jobs.map(job => job.name), allJobs))
  assert.deepEqual(result.exposed, [])
  assert.ok(result.jobs.every(job => !job.removed))
})

function runDoors(context, continuation = '') {
  const start = door.indexOf('\n', door.indexOf('Two successful calls with one attempt key'))
  const first = door.slice(start, door.indexOf('const proveFaults'))
  const final = door.slice(proofEnd)
  const request = door.slice(door.indexOf('function registrationRequest()'), door.indexOf('const beforeRegistration ='))
  return runInNewContext('(async () => {\n' + request + first + continuation + final + '\n})()', {
    randomUUID, collectLedgerCredentials() {}, appPort: '31415', proveFunctionStreams() {},
    eventually, checkLedgerOutput, spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    functionStreamLogsMatch: () => true, ...context,
  })
}

test('a failed log scan stops the repeat up and failed startup output stays private', async () => {
  const steps = []
  const context = {
    config, join, composeArgs: [...compose, '--file', join(config, 'connections.compose.json')],
    applicationContainer: running, bundle: '/bundle', manifest: {}, recordId: randomUUID(),
    proveProvidedLedger() { return { verifyRepeat: () => steps.push('read') } },
    checkLedgerLogs() { throw new Error('Could not collect all service logs.') },
    compose() {
      steps.push('up')
      throw new Error(randomUUID())
    },
  }
  await assert.rejects(runDoors(context), { message: 'Could not collect all service logs.' })
  assert.deepEqual(steps, [])
  await assert.rejects(runDoors({ ...context, checkLedgerLogs() { steps.push('scan') } }),
    { message: 'Could not repeat startup for the ledger proof.' })
  assert.deepEqual(steps, ['scan', 'up', 'scan'])
})

test('a failed initial ledger read keeps precedence over a failed service log scan', async () => {
  const { steps, run } = rolloutJourney()
  const failure = new Error('Could not verify creation of the provided ledger.')
  await assert.rejects(run({
    composeArgs: provided,
    proveProvidedLedger() { steps.push('create'); throw failure },
    checkLedgerLogs() { steps.push('scan'); throw new Error('Could not collect all service logs.') },
  }), error => error === failure)
  assert.deepEqual(steps, ['create', 'scan', 'The final ledger log scan also failed.'])
})

test('the provided overlay checks logs before replacement and hides failed rollout output', async () => {
  const rollout = door.split('process.env.REGISTRY_FUNCTIONS_BUNDLE_SHA256 = rolloutDigest\n')[1].split('const rolled =')[0]
  const steps = []
  const context = {
    config, join, composeArgs: [...compose],
    proveProvidedLedger() { return { verifyRepeat() {}, rotate() {}, verifyRetention() { steps.push('retention') } } },
    proveLedgerIsolation() {},
    applicationContainer: running, bundle: '/bundle', manifest: {}, recordId: randomUUID(),
    checkLedgerLogs(_config, _args, passwords) {
      if (!passwords) throw new Error('Missing passwords')
      if (steps.length) assert.ok(passwords.has('prior'))
      passwords.add('prior')
      steps.push('scan')
    },
    compose(...args) { if (args.includes('--force-recreate')) steps.push('replace') },
  }
  await runDoors(context, rollout)
  assert.deepEqual(steps, ['replace'])
  steps.length = 0
  context.composeArgs.push('--file', join(config, 'connections.compose.json'))
  await runDoors(context, rollout)
  assert.deepEqual(steps, ['scan', 'retention', 'scan', 'replace', 'scan'])
  steps.length = 0
  await assert.rejects(runDoors({ ...context, compose(...args) {
    if (args.includes('--force-recreate')) throw new Error(randomUUID())
  } }, rollout), { message: 'Could not replace the application for the ledger proof.' })
  assert.deepEqual(steps, ['scan', 'retention', 'scan', 'scan'])
})

function rolloutJourney() {
  const end = door.slice(door.indexOf('assert.deepEqual(sessionSnapshot(), beforeRollout'), proofEnd)
  const steps = []
  const sessionCookie = randomUUID()
  const recordId = randomUUID()
  const ledger = {
    verifyRepeat() {}, rotate() {}, verifyRetention() {},
    stopRestored(compose) {
      compose('stop')
      return [running, exited]
    },
  }
  const context = {
    config, join, assert, composeArgs: [...compose], applicationContainer: running, bundle: '/bundle', manifest: {}, recordId,
    sessionSnapshot: () => 'same', beforeRollout: 'same', sessionCookie,
    registered: { status: 200 }, replay: { status: 200 }, products: {}, forbidden: [],
    functionTimeouts: undefined, hostFailure: undefined, journalRecovery: undefined,
    console: { log(value) { steps.push(JSON.parse(value).doors) }, error(...args) { steps.push(...args) } },
    registrar: { cookies: new Map([['__Host-registry-session', sessionCookie]]) },
    async registeredIds() { steps.push('read'); return [recordId] },
    proveProvidedLedger() { steps.push('create'); return ledger },
    async proveRestoredRegistration(original) {
      assert.equal(original, ledger)
      await new Promise(resolve => setImmediate(resolve))
      steps.push('restore')
    },
    proveLedgerIsolation() {},
    checkLedgerLogs(_config, _args, passwords, requiredIds) {
      assert.deepEqual(requiredIds, steps.includes('stop') ? [running, exited] : undefined)
      if (steps.includes('read')) assert.ok(passwords.has('prior'))
      passwords.add('prior')
      steps.push('scan')
    },
    compose(command) { steps.push(command) },
  }
  return { steps, run: overrides => runDoors({ ...context, ...overrides }, end) }
}

test('a missing stream fixture fails the provided proof after the final log scan without a receipt', async () => {
  const { steps, run } = rolloutJourney()
  const failure = new Error('Stream fixture unavailable.')
  await assert.rejects(run({
    composeArgs: provided,
    async proveFunctionStreams() { throw failure },
  }), error => error === failure)
  assert.deepEqual(steps, ['create', 'scan', 'up', 'scan'])
})

test('stream log collection checks both channels before matching and keeps failures private', async () => {
  const canary = randomUUID()
  const result = { status: 0, stdout: '', stderr: '' }
  for (const [spawnSync, message] of [
    [() => ({ ...result, stdout: canary }), 'A database credential appears in a service log.'],
    [() => ({ ...result, stderr: canary }), 'A database credential appears in a service log.'],
    [() => ({ ...result, status: 1, stderr: canary }), 'Could not collect all service logs.'],
    [() => ({ ...result, error: new Error(canary) }), 'Could not collect all service logs.'],
    [() => { throw new Error(canary) }, 'Could not collect application logs.'],
  ]) {
    const { steps, run } = rolloutJourney()
    await assert.rejects(run({
      composeArgs: provided, collectLedgerCredentials(_config, passwords) { passwords.add(canary) },
      spawnSync, functionStreamLogsMatch() { steps.push('match'); return true },
    }), error => error.message === message && !error.cause && Object.keys(error).length === 0)
    assert.deepEqual(steps, ['create', 'scan', 'up', 'scan'])
  }
})

test('missing stream logs exhaust the wait without exposing call IDs or logs or emitting a receipt', async () => {
  const { steps, run } = rolloutJourney()
  const callId = 'a'.repeat(32)
  await assert.rejects(run({
    composeArgs: provided, functionStreamLogsMatch,
    proveFunctionStreams: () => ({
      'disconnect-stream': callId, 'disconnect-stream-reopened': 'c'.repeat(32),
      'late-product-stream': '4'.repeat(32), 'late-product-stream-opt-in': '5'.repeat(32),
    }),
    spawnSync: () => ({ status: 0, stdout: '', stderr: '{"callId":"' + callId + '","message":"synthetic data"}' }),
    eventually: (check, detail) => eventually(check, detail, 1),
  }), error => error.message === 'The application logs did not confirm the streamed calls.' && !error.cause)
  assert.deepEqual(steps, ['create', 'scan', 'up', 'scan'])
})

test('only the provided proof awaits restore after the final signed-in read and before success output', async () => {
  const { steps, run } = rolloutJourney()
  await run()
  assert.deepEqual(steps.splice(0), ['read', 'proved'])
  for (const overlay of ['compose.local.yaml', 'candidate-host.compose.yaml']) {
    const composeArgs = [...compose, '--file', overlay, '--file', join(config, 'connections.compose.json')]
    await run({ composeArgs })
    assert.deepEqual(steps.splice(0), ['create', 'scan', 'up', 'read', 'restore', 'stop', 'scan', 'proved'])
  }
  await assert.rejects(run({ composeArgs: provided, registeredIds: async () => [] }), /original session must still authorize/u)
  assert.deepEqual(steps, ['create', 'scan', 'up', 'scan'])
})

test('a failed final scan blocks success output and preserves the original failure when both fail', async () => {
  const { steps, run } = rolloutJourney()
  const failure = new Error('Could not read the original Record after restore.')
  const scanFailure = new Error('Could not collect all service logs.')
  for (const [restoreFails, scanFails] of [[true, false], [false, true], [true, true]]) {
    await assert.rejects(run({
      composeArgs: provided,
      async proveRestoredRegistration() {
        steps.push('restore')
        if (restoreFails) throw failure
      },
      checkLedgerLogs() {
        steps.push('scan')
        if (scanFails && steps.includes('read')) throw scanFailure
      },
    }), error => error === (restoreFails ? failure : scanFailure))
    const expected = ['create', 'scan', 'up', 'read', 'restore', 'stop', 'scan']
    if (restoreFails && scanFails) expected.push('The final ledger log scan also failed.')
    assert.deepEqual(steps.splice(0), expected)
  }
})

const config = '/input'
const compose = ['compose', '--project-name', 'proof']
const provided = [...compose, '--file', join(config, 'connections.compose.json')]
const running = 'a'.repeat(12)
const exited = 'b'.repeat(12)

// Each row holds all copies of one password from prepare-inputs.mjs.
const passwordFiles = [
  ['breg/admin/secrets/runtime-database-url'],
  ['breg/admin/secrets/migration-database-url'],
  ['breg/rehearsal/secrets/runtime-database-url'],
  ['breg/rehearsal/secrets/migration-database-url'],
  ['session/secrets/runtime-database-url', 'postgres/session-runtime-password'],
  ['session/secrets/migration-database-url', 'postgres/session-migration-password'],
  ['postgres/thunderid-password', 'thunderid/bootstrap-secrets/DB_CONFIG_PASSWORD', 'thunderid/secrets/DB_CONFIG_PASSWORD'],
  ['thunderid/bootstrap-secrets/ADMIN_PASSWORD'],
  ['browser-passwords/REGISTRAR_PASSWORD', 'thunderid/secrets/REGISTRAR_PASSWORD'],
  ['browser-passwords/SECOND_REGISTRAR_PASSWORD', 'thunderid/secrets/SECOND_REGISTRAR_PASSWORD'],
]

function fixture(t, prepared = true) {
  const admin = randomUUID() + '@'
  const url = 'postgresql://admin:' + encodeURIComponent(admin) + '@postgres/postgres'
  const ledger = randomUUID()
  const retained = randomUUID()
  const generated = new Map([['connection-ledger', ledger], ['connection-retained', retained]])
  const inputs = new Map()
  for (const files of passwordFiles) {
    const password = randomBytes(32).toString('hex')
    for (const file of files) inputs.set(join(config, file), password)
  }
  const logs = new Map([[running, { stdout: 'ready' }], [exited, { stderr: 'done' }]])
  const calls = []
  const listing = { status: 0, stdout: [running, exited].join('\n'), stderr: '' }
  let comparisons
  t.mock.method(fs, 'writeFileSync', (path, data) => {
    if (path !== '/ledger-comparisons' || comparisons) throw new Error('Unexpected write')
    comparisons = data
  })
  t.mock.method(fs, 'readdirSync', () => [...generated.keys()])
  t.mock.method(fs, 'readFileSync', path => {
    if (path === '/ledger-comparisons' && comparisons) return comparisons
    if (path === join(config, 'connections-admin/admin-database-url')) return url + '\n'
    if (inputs.has(path)) {
      const value = inputs.get(path)
      if (value instanceof Error) throw value
      return path.endsWith('-database-url') ? 'postgresql://role:' + value + '@postgres:5432/business' : value
    }
    for (const [name, password] of generated) {
      if (path === join(config, 'connection-credentials', name)) return JSON.stringify({ password })
    }
    throw new Error('Unexpected input')
  })
  t.mock.method(childProcess, 'spawnSync', (command, args) => {
    calls.push([command, ...args])
    if (args[0] === 'compose') return listing
    return { status: 0, stdout: '', stderr: '', ...logs.get(args[1]) }
  })
  const passwords = new Set()
  const prepare = () => prepareLedgerComparisons(config)
  if (prepared) prepare()
  const check = ids => checkLedgerLogs(config, compose, passwords, ids)
  return { prepare, check, admin, url, ledger, retained, generated, inputs, logs, calls, listing }
}

test('the scan covers both streams of every container, including the exited provisioner', t => {
  const { check, calls } = fixture(t)
  check()
  // Keep command arguments out of assertion diffs even if they regress.
  assert.ok(isDeepStrictEqual(calls, [
    ['docker', ...compose, '--profile', 'setup', 'ps', '--all', '--quiet'],
    ['docker', 'logs', running], ['docker', 'logs', exited],
  ]))
})

for (const [generation, stream] of [['old', 'stdout'], ['old', 'stderr'], ['current', 'stdout'], ['current', 'stderr']]) {
  for (const read of ['successful', 'failed']) {
    test(`final stop checks the ${generation} canary on ${stream} after a ${read} restored read`, async t => {
      const { ledger, generated, logs } = fixture(t)
      const current = randomUUID()
      const { steps, run } = rolloutJourney()
      const failure = new Error('Could not read the original Record after restore.')
      const proof = run({
        composeArgs: provided, checkLedgerLogs,
        async proveRestoredRegistration() {
          generated.set('connection-ledger', current)
          steps.push('restore')
          if (read === 'failed') throw failure
        },
        compose(...args) {
          steps.push(args[0])
          // Neither value appears in the logs until the whole restored project stops.
          if (isDeepStrictEqual(args, ['stop']) && steps.includes('restore')) {
            logs.set(running, { [stream]: generation === 'old' ? ledger : current })
          }
        },
      })
      const error = await proof.then(() => undefined, error => error)
      assert.ok(read === 'failed' ? error === failure
        : error?.message === 'A database credential appears in a service log.' && !error.cause)
      const expected = ['create', 'up', 'read', 'restore', 'stop']
      if (read === 'failed') expected.push('The final ledger log scan also failed.')
      assert.ok(isDeepStrictEqual(steps, expected))
    })
  }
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

for (const files of passwordFiles) {
  const source = files[0]
  for (const [id, stream] of [[running, 'stdout'], [exited, 'stderr']]) {
    test(`the scan rejects the password from ${source} on ${stream} without quoting it`, t => {
      const { check, inputs, logs } = fixture(t)
      const password = inputs.get(join(config, source))
      logs.set(id, { [stream]: 'prefix ' + password + ' suffix' })
      refuses(check, 'A database credential appears in a service log.')
    })
  }

  for (const code of ['ENOENT', 'EACCES']) {
    test(`${code} reading ${source} fails the first scan without exposing the input`, t => {
      const { prepare, check, inputs } = fixture(t, false)
      const error = Object.assign(new Error(inputs.get(join(config, source))), { code })
      for (const file of files) inputs.set(join(config, file), error)
      refuses(prepare, 'Could not read the ledger proof credentials.')
      refuses(check, 'Could not read the ledger proof credentials.')
    })
  }
}

test('an incomplete fixture collection still checks ledger logs and retries until complete', t => {
  const { prepare, check, inputs, logs, ledger } = fixture(t, false)
  const file = join(config, 'thunderid/bootstrap-secrets/ADMIN_PASSWORD')
  const value = inputs.get(file)
  inputs.set(file, '')
  refuses(prepare, 'Could not read the ledger proof credentials.')
  logs.set(exited, { stderr: ledger })
  refuses(check, 'A database credential appears in a service log.')
  logs.set(exited, {})
  refuses(check, 'Could not read the ledger proof credentials.')
  inputs.set(file, value)
  prepare()
  check()
})

test('fixture password prefixes on either stream are harmless', t => {
  const { check, inputs, logs } = fixture(t)
  const partial = [...inputs.values()].map(value => value.slice(0, -1)).join(' ')
  logs.set(running, { stdout: partial, stderr: partial })
  check()
})

test('rotation keeps every fixture password available even if its files become unreadable', t => {
  const { check, inputs, logs, generated } = fixture(t)
  const values = new Set(inputs.values())
  check()
  generated.set('connection-ledger', randomUUID())
  check()
  inputs.clear()
  check()
  for (const value of values) {
    for (const stream of ['stdout', 'stderr']) {
      logs.set(exited, { [stream]: value })
      refuses(check, 'A database credential appears in a service log.')
    }
  }
})

test('both stopped streams of every one-off use the same credentials across rotation', t => {
  const { jobs, status } = runJobs(t)
  assert.equal(status, 0)
  assert.ok(isDeepStrictEqual(jobs.map(job => job.name), allJobs))
  const { check, admin, url, ledger, generated, logs, listing } = fixture(t)
  const sibling = randomUUID()
  generated.set('connection-sibling.json', sibling)
  check()
  generated.delete('connection-sibling.json')
  const rotated = randomUUID()
  generated.set('connection-ledger', rotated)
  // Model a complete stopped inventory independently of the runner's retention policy.
  const ids = jobs.map(job => job.id)
  listing.stdout += '\n' + ids.join('\n')
  const stopped = () => check(ids)
  for (const id of ids) {
    for (const stream of ['stdout', 'stderr']) {
      for (const value of [url, admin, ledger, rotated, sibling]) {
        logs.set(id, { [stream]: 'prefix ' + value + ' suffix' })
        refuses(stopped, 'A database credential appears in a service log.')
      }
      logs.set(id, { [stream]: null })
      refuses(stopped, 'Could not collect all service logs.')
    }
    logs.set(id, {})
  }
  stopped()
})

test('administrator URL, decoded password, sibling, retained, old and rotated passwords fail without values', t => {
  const { check, admin, url, ledger, retained, generated, logs } = fixture(t)
  const sibling = randomUUID()
  generated.set('connection-sibling.json', sibling)
  check()
  const rotated = randomUUID()
  generated.set('connection-ledger', rotated)
  for (const value of [url, admin, retained, ledger, rotated, sibling]) {
    for (const [id, stream] of [[running, 'stdout'], [exited, 'stderr']]) {
      logs.set(id, { [stream]: 'prefix ' + value + ' suffix' })
      refuses(check, 'A database credential appears in a service log.')
      logs.set(id, {})
    }
  }
})

test('a failed render still checks both log streams against the previous credential before reporting missing input', t => {
  const { check, generated, logs, ledger } = fixture(t)
  check()
  generated.delete('connection-ledger')
  for (const stream of ['stdout', 'stderr']) {
    logs.set(exited, { [stream]: ledger })
    refuses(check, 'A database credential appears in a service log.')
  }
  logs.set(exited, {})
  refuses(check, 'Could not read the ledger proof credentials.')
})

test('a successful listing cannot emit a known password on stderr with clean service logs', t => {
  const { check, listing, admin } = fixture(t)
  listing.stderr = 'warning: ' + admin
  refuses(check, 'A database credential appears in a service log.')
})

test('a successful command with a missing listing or log stream fails without Docker output', t => {
  const { check, listing, logs } = fixture(t)
  const message = 'Could not collect all service logs.'
  for (const stream of ['stdout', 'stderr']) {
    logs.set(exited, { [stream]: null })
    refuses(check, message)
  }
  logs.set(exited, {})
  listing.stdout = null
  refuses(check, message)
})

test('failed enumeration, missing containers and failed log reads refuse without Docker output', t => {
  const { check, listing, logs, ledger } = fixture(t)
  const message = 'Could not collect all service logs.'
  logs.set(exited, { status: 1, stdout: ledger, stderr: randomUUID() })
  refuses(check, message)
  listing.stdout = ''
  refuses(check, message)
  Object.assign(listing, { status: 1, stdout: running, stderr: ledger })
  refuses(check, message)
  childProcess.spawnSync.mock.mockImplementation(() => { throw new Error(ledger) })
  refuses(check, message)
})

test('missing or unreadable ledger input fails without exposing parser errors', t => {
  const { check, generated } = fixture(t)
  generated.set('connection-ledger', undefined)
  refuses(check, 'Could not read the ledger proof credentials.')
  generated.delete('connection-ledger')
  refuses(check, 'Could not read the ledger proof credentials.')
  fs.readFileSync.mock.mockImplementation(() => randomUUID())
  refuses(check, 'Could not read the ledger proof credentials.')
})
