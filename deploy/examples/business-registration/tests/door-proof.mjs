// The network proof of the call pass on a running reference host. A registrar signs in and
// registers a business through the real function. The door probe then takes the function
// host's place in its namespace, and the registrar's next call reaches the probe with a
// real pass. It proves:
// - the function host's position reaches no Session check listener, no product and no
//   name, and the functions door admits the pass only on its declared product;
// - the products' position, where Casework runs, reaches no Session check listener;
// - the gateway removes each Set-Cookie that names a Session cookie, in any letter case,
//   and passes the function's own.
// The function host comes back before the proof ends.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createPublicKey, randomUUID } from 'node:crypto'
import { lstatSync, readFileSync, renameSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { cookieLines, forbidden } from './door-probe.mjs'
import { jwksDifferences } from './jwks-diff.mjs'
import { checkLedgerLogs, checkLedgerOutput, collectLedgerCredentials } from './ledger-logs.mjs'
import {
  eventually, proveCommittedTimeout, proveFunctionTimeouts, proveHostFailure, proveJournalRecovery, servedAnswer,
} from './live-function-faults.mjs'
import { functionStreamLogsMatch, proveFunctionStreams } from './live-function-streams.mjs'
import { proveLedgerIsolation, proveProvidedLedger, provisionedDatabases, stageLedgerRollout } from './provided-ledger.mjs'
import { issuer, json, origin, referenceHost } from './reference-browser.mjs'
import { traceJoin } from './trace-join.mjs'

const [config, passwords, bundle, bundleDigest, appPort, issuerPort, ...composeArgs] = process.argv.slice(2)
const { Browser, compose: hostCompose, exchange } = referenceHost({ config, appPort, issuerPort, composeArgs })
const route = '/api/functions/register-business'
// The functions door as the function host's namespace reaches it in Compose.
const productsUrl = '127.0.0.1:8130'
const hostSocket = '/run/registry/functions/host.sock'
// The same socket from here. Every call to a host that may still be starting goes through served.
const socket = join(config, 'functions/host.sock')
const served = (call, detail) => servedAnswer({ socket, call, detail })
const applicationContainer = hostCompose('ps', '-q', 'application').trim()
assert.match(applicationContainer, /^[0-9a-f]{12,64}$/u, 'The function host is not running.')
const probe = fileURLToPath(new URL('door-probe.mjs', import.meta.url))
const manifest = JSON.parse(readFileSync(join(bundle, 'manifest.json'), 'utf8'))
const { declarationDigest } = manifest
assert.match(declarationDigest, /^[0-9a-f]{64}$/u, 'The bundle manifest names no declaration digest.')

// The browser's Compose wrapper returns only stdout. Keep both streams private for the ledger proof.
function compose(...args) {
  if (!providedLedger) return hostCompose(...args)
  let result
  try {
    result = spawnSync('docker', [...composeArgs, ...args], { encoding: 'utf8', maxBuffer: 16 << 20 })
    checkLedgerOutput(ledgerPasswords, result)
    return result.stdout
  } catch {
    // The exit code, signal or system error code, and never the output.
    const reason = result?.error?.code ?? result?.signal ?? (result?.status ? 'exit ' + result.status : undefined)
    throw new Error(reason ? `Ledger probe command failed: ${reason}.` : 'Ledger probe command failed.')
  }
}

function docker(...args) {
  const result = spawnSync('docker', args, { encoding: 'utf8', maxBuffer: 1 << 20 })
  if (result.status !== 0) throw new Error('docker ' + args[0] + ' failed.\n' + result.stderr.slice(-2000))
  return result.stdout.trim()
}

const applicationImage = docker('inspect', '--format', '{{.Image}}', applicationContainer)

// One container in a running service's namespace, in the function host's image and as its
// user, read-only, with no capabilities and only the probe mounted.
function inNamespace(service, detach, ...command) {
  const owner = compose('ps', '-q', service).trim()
  assert.match(owner, /^[0-9a-f]{12,64}$/u, `${service} is not running.`)
  const application = JSON.parse(compose('config', '--format', 'json')).services.application
  return docker('run', ...detach ? ['-d'] : [], '--rm', '--pull', 'never', '--network', `container:${owner}`,
    '--user', application.user ?? 'node', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
    '-v', `${probe}:/run/reference/door-probe.mjs:ro`,
    ...service === 'function-relay' ? ['-v', `${config}/functions:/run/registry/functions`] : [],
    '--entrypoint', 'node', applicationImage, ...command)
}

const reachScript = targets => `
  const { reachAll } = await import('/run/reference/door-probe.mjs')
  console.log(JSON.stringify(await reachAll(${JSON.stringify(targets)})))
`

const registrar = await signInRegistrar(Browser)
const sessionCookie = registrar.cookies.get('__Host-registry-session')

async function signInRegistrar(Browser) {
  const browser = new Browser()
  await browser.signIn('/apply/', 'reference-registrar', readFileSync(join(passwords, 'REGISTRAR_PASSWORD'), 'utf8').trim())
  return browser
}

const recordsPath = '/registry/businesses/v1/records/businesses'
async function registeredIds(registrar) {
  const answer = await registrar.app(recordsPath, { headers: { 'Registry-Access-Profile': 'business-registrar' } })
  assert.equal(answer.status, 200, 'The registrar must be able to list the businesses.')
  const { items, pageInfo } = json(answer)
  assert.equal(pageInfo.nextCursor, null, 'The disposable register must fit on one page.')
  return items.map(record => record.recordId).sort()
}

async function issuerKeys(exchange) {
  try {
    const response = await exchange(issuer + '/oauth2/jwks')
    const { keys } = json(response)
    if (response.status !== 200 || !Array.isArray(keys) || !keys.length) throw new Error('Missing keys.')
    // The comparison indexes by ID, so duplicate IDs would hide a key.
    const ids = new Set()
    for (const key of keys) {
      if (typeof key.kid !== 'string' || !key.kid.trim() || ids.has(key.kid)) throw new Error('Invalid key ID.')
      ids.add(key.kid)
      // Import alone accepts empty RSA values and ignores invalid base64url characters.
      const material = createPublicKey({ key, format: 'jwk' }).export({ format: 'jwk' })
      if (Object.entries(material).some(([field, value]) => !value || key[field] !== value)) throw new Error('Invalid public key.')
    }
    return { keys }
  } catch {
    throw new Error('Could not read the issuer signing keys.')
  }
}

// The service store entry the registration put, and the database the store connection
// reaches, read through the registration function on the serving host.
async function readStoredEntry(browser) {
  const answer = await served(() => browser.app(route + '/__reference-store/' + encodeURIComponent(recordId)),
    'The store probe did not answer.')
  if (answer.status !== 200) throw new Error('The store probe failed.')
  return json(answer)
}

async function proveRestoredRegistration(ledger) {
  const before = await issuerKeys(exchange)
  ledger.restore({ config, compose, scanLogs })

  function port(target) {
    const mapping = compose('port', 'edge', target).trim()
    const match = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/u.exec(mapping)
    const port = match && Number(match[1])
    if (!port || port > 65535 || port === 8443 || port === 9443) throw new Error('Invalid edge mapping.')
    return port
  }

  let restored
  try {
    // Reopen the restored CA and wait for the signed-out redirect on the replacement edge.
    const appPort = port('8080')
    const issuerPort = port('9443')
    if (appPort === issuerPort) throw new Error('Duplicate edge mapping.')
    restored = referenceHost({ config, appPort, issuerPort, composeArgs })
    await eventually(async () => {
      const response = await restored.exchange(origin + '/apply/').catch(() => undefined)
      return response?.status === 302
    }, 'The restored gateway did not become ready.')
  } catch {
    throw new Error('Could not open the restored reference host.')
  }
  const after = await issuerKeys(restored.exchange)
  if (jwksDifferences(before, after).length) throw new Error('The issuer signing keys changed during restore.')

  let fresh
  try {
    fresh = await signInRegistrar(restored.Browser)
    const cookie = fresh.cookies.get('__Host-registry-session')
    if (!cookie || cookie === sessionCookie) throw new Error('Missing fresh session.')
  } catch {
    throw new Error('Could not sign in a fresh registrar after restore.')
  }
  try {
    if (!(await registeredIds(fresh)).includes(recordId)) throw new Error('Missing Record.')
  } catch {
    throw new Error('Could not read the original Record after restore.')
  }
  assert.deepEqual(await readStoredEntry(fresh), storedEntry, 'The restored store must keep the entry and its version.')
}

function registrationRequest() {
  return {
    method: 'POST', headers: { 'Idempotency-Key': randomUUID() },
    body: { legalName: 'Synthetic business for the door proof', registrationNumber: 'DOOR-' + randomUUID().slice(0, 8) },
  }
}

// This exercise owns the disposable Compose project and its private socket
// directory. Never ask the serving process to displace another listener.
function crashExercise() {
  const id = service => {
    const container = compose('ps', '-q', service).trim()
    assert.match(container, /^[0-9a-f]{12,64}$/u)
    return container
  }
  const peers = () => ['breg', 'coordinator', 'gateway', 'session', 'function-relay'].map(service =>
    docker('inspect', '--format', '{{.Id}} {{.State.StartedAt}}', id(service)))
  const before = peers()
  const owner = id('application')
  const state = () => docker('inspect', '--format', '{{.State.Status}} {{.State.ExitCode}}', owner)
  const original = lstatSync(socket)
  assert.ok(original.isSocket() && original.uid === process.getuid())
  return {
    interrupt() {
      assert.equal(id('application'), owner)
      docker('kill', '--signal=SIGKILL', owner)
    },
    async recover() {
      await eventually(() => state() === 'exited 137', 'The interrupted host did not stop.')
      // Confirm refusal on the leftover socket before moving just that
      // socket aside. Any unexpected restart or replacement stops the test.
      compose('start', 'application')
      await eventually(() => state() === 'exited 1', 'Expected a refused start on the stale listener.')
      const logs = spawnSync('docker', ['logs', owner], { encoding: 'utf8', timeout: 60_000 })
      assert.ok(logs.status === 0 && logs.stderr.includes('Verify the previous owner stopped'),
        'The pinned host did not report the occupied socket.')
      assert.equal(compose('ps', '-q', 'application').trim(), '')
      const stale = lstatSync(socket)
      assert.ok(stale.isSocket() && stale.uid === original.uid && stale.ino === original.ino && stale.dev === original.dev)
      renameSync(socket, socket + '.interrupted-' + randomUUID())
      compose('start', 'application')
      await servedAnswer({
        socket, call: () => registrar.app(route + '/__reference-rollout'), accept: answer => answer.status === 200,
        detail: 'The recovered Functions host did not become ready.',
      })
      assert.equal(id('application'), owner)
      assert.deepEqual(peers(), before, 'Recovery must restart only the Functions host.')
    },
  }
}

const beforeRegistration = await registeredIds(registrar)
const registration = registrationRequest()
const registered = await registrar.app(route, registration)
assert.equal(registered.status, 200, 'The function did not register the business.')
const { recordId } = json(registered)
assert.match(recordId, /^[0-9a-f-]{36}$/iu)
const replay = await registrar.app(route, registration)
assert.equal(replay.status, 200, 'The same attempt key must return a successful registration.')
assert.equal(json(replay).recordId, recordId, 'The retry must return the same committed Record.')
for (const response of [registered, replay]) assert.match(response.headers['registry-call-id'], /^[0-9a-f]{32}$/u)
assert.notEqual(registered.headers['registry-call-id'], replay.headers['registry-call-id'])
// The signed call's identifier joins Session's journal and BReg's audit (#3288).
const journalText = path => readFileSync(join(config, path), 'utf8')
async function correlate(callId) {
  for (const deadline = Date.now() + 60_000; ;) {
    try {
      return traceJoin(callId,
        { session: journalText('session/audit/audit.jsonl'), breg: journalText('breg/audit/audit.jsonl') })
    } catch (error) {
      // A journal entry can land after the answer, so retry before naming the gap.
      if (Date.now() >= deadline) throw error
      await new Promise(resolve => setTimeout(resolve, 100))
    }
  }
}
await correlate(registered.headers['registry-call-id'])
assert.deepEqual(await registeredIds(registrar), [...beforeRegistration, recordId].sort(),
  'Two successful calls with one attempt key must add exactly one Record.')

const providedLedger = composeArgs.includes(join(config, 'connections.compose.json'))
const ledgerPasswords = new Set()
let restoredContainers
// The store entry and the function host read before the rollout replaces the host.
let storedEntry
let hostBeforeRollout
function scanLogs(containers) {
  if (providedLedger) checkLedgerLogs(config, composeArgs, ledgerPasswords, containers)
}

async function proveDoors() {
  let ledger
  let committedTimeout
  if (providedLedger) {
    // Cover the first attached probes and still scan service logs immediately before repeat startup.
    collectLedgerCredentials(config, ledgerPasswords)
    ledger = proveProvidedLedger({
      composeArgs, applicationContainer, bundle, manifest, recordId, passwords: ledgerPasswords,
    })
    scanLogs()
    const since = Date.now()
    try {
      compose('up', '--wait', '--wait-timeout', '60', '--no-build', '--pull', 'never')
    } catch {
      throw new Error('Could not repeat startup for the ledger proof.')
    }
    const repeated = ledger.verifyRepeat(since)
    proveLedgerIsolation({ config, composeArgs, applicationContainer: repeated, manifest, passwords: ledgerPasswords })
    const request = registrationRequest()
    const register = async () => {
      const answer = await served(() => registrar.app(route, request), 'The rotated function did not answer.')
      if (answer.status !== 200) throw new Error('Registration failed after rotation.')
      return json(answer).recordId
    }
    const rotated = await ledger.rotate({ config, compose, scanLogs, register })
    ledger.verifyRetention(config, rotated)
    const calls = await proveFunctionStreams({ appPort, config, cookieHeader: () => registrar.cookieHeader() })
    await eventually(() => {
      let result
      try {
        result = spawnSync('docker', ['logs', rotated], { encoding: 'utf8', maxBuffer: 16 << 20, timeout: 60_000 })
      } catch {
        throw new Error('Could not collect application logs.')
      }
      // The host writes outcomes to stdout and function logs to stderr. Guard both.
      checkLedgerOutput(ledgerPasswords, result)
      return functionStreamLogsMatch(calls, result.stderr)
    }, 'The application logs did not confirm the streamed calls.')
  }

  const proveFaults = process.env.REFERENCE_JOURNAL_PROOF === 'true'
  const journal = join(config, 'session/audit')
  const functionTimeouts = proveFaults ? await proveFunctionTimeouts({
    appPort, config, browser: registrar, route,
    timeoutSeconds: manifest.functions.find(item => item.id === 'register-business').timeoutSeconds,
  }) : undefined
  const hostFailure = proveFaults ? await proveHostFailure({ browser: registrar, route, compose, journal, socket }) : undefined
  let journalRecovery

  // Casework runs in the products' namespace, beside BReg.
  const productsTargets = [['127.0.0.1', 8130], ['127.0.0.1', 8121], ['127.0.0.1', 8124], ['edge', 8121], ['edge', 8124]]
  const products = JSON.parse(inNamespace('upstreams', false, '--input-type=module', '-e', reachScript(productsTargets)))
  assert.deepEqual(products, { '127.0.0.1:8130': 'refused', '127.0.0.1:8121': 'refused', '127.0.0.1:8124': 'refused', 'edge:8121': 'refused', 'edge:8124': 'refused' })

  compose('stop', 'application')
  let stand
  try {
    stand = inNamespace('function-relay', true, '/run/reference/door-probe.mjs', 'unix:' + hostSocket, productsUrl,
      'businesses', 'casework', declarationDigest, bundleDigest)
    const absent = 'The door probe did not answer in the function host\'s place.'
    const proof = await served(() => registrar.app(route, {
      method: 'POST',
      body: { readPath: '/v1/records/businesses/' + encodeURIComponent(recordId), accessProfile: 'business-registrar' },
    }), absent)
    assert.equal(proof.status, 200, absent)
    assert.deepEqual(json(proof), {
      reach: Object.fromEntries(forbidden.map(([host, port]) => [`${host}:${port}`, host === '127.0.0.1' ? 'refused' : 'unreachable'])),
      door: {
        declared: '200', undeclared: '403 session.refused', 'dot segment': '403 session.refused',
        'not a pass': '403 session.refused', 'two bearers': '403 session.refused', cookie: '403 session.refused',
        'source profile': '403 session.refused', release: '204', 'after release': '403 session.call-ended',
      },
    })
    assert.deepEqual(proof.headers['set-cookie'], [cookieLines(route).at(-1)])
    assert.equal(registrar.cookies.get('__Host-registry-session'), sessionCookie)
    assert.equal((await registrar.app('/session/me')).status, 200)
    if (proveFaults) {
      journalRecovery = await proveJournalRecovery({
        journal,
        admit: () => registrar.app(route, {
          method: 'POST',
          body: { journalProbe: true, readPath: '/v1/records/businesses/' + encodeURIComponent(recordId) },
        }),
        swap: () => inNamespace('function-relay', false, '--input-type=module', '-e',
          `import { get } from 'node:http'
        get({ socketPath: '${hostSocket}', path: '/__journal-swap' }, reply => reply.pipe(process.stdout))`),
        sessionStart: () => docker('inspect', '--format', '{{.State.StartedAt}}', compose('ps', '-q', 'session').trim()),
      })
    }
  } finally {
    if (stand) docker('stop', stand)
    compose('start', 'application')
  }

  if (providedLedger) {
    // The entry the registration put, read before the rollout replaces the host. The store
    // and the connection named store each have their own database.
    const databases = new Map(provisionedDatabases(manifest).map(entry => [entry.connection, entry.database]))
    hostBeforeRollout = compose('ps', '-q', 'application').trim()
    storedEntry = await readStoredEntry(registrar)
    assert.deepEqual(storedEntry.entry?.value, { recordId }, 'The registration must put its store entry.')
    assert.match(storedEntry.entry.version, /^\S+$/u, 'A store entry has a version.')
    assert.equal(storedEntry.connection, databases.get('store'), 'The store connection reaches its own database.')
    assert.ok(databases.has('_store') && databases.get('_store') !== databases.get('store'),
      'The service store has a database apart from the store connection.')
  }

  const rolloutBundle = process.env.REFERENCE_ROLLOUT_BUNDLE
  const rolloutDigest = process.env.REFERENCE_ROLLOUT_SHA256
  assert.ok(rolloutBundle, 'The runner must export a code-only rollout bundle.')
  assert.ok(/^[0-9a-f]{64}$/u.test(rolloutDigest) && rolloutDigest !== bundleDigest,
    'A code-only export must change the bundle digest.')
  let rolledManifest
  try {
    rolledManifest = JSON.parse(readFileSync(join(rolloutBundle, 'manifest.json'), 'utf8'))
  } catch {
    throw new Error('Could not read the rollout manifest.')
  }
  assert.ok(rolledManifest?.declarationDigest === declarationDigest, 'The declaration digest must survive the code-only export.')
  const marker = route + '/__reference-rollout'
  const servedMarker = async (status, detail) => {
    const answer = await served(() => registrar.app(marker), detail)
    assert.equal(answer.status, status, detail)
    return answer
  }
  await servedMarker(405, 'The original registration code must be serving before the rollout.')
  const sessionSnapshot = () => {
    const container = compose('ps', '--status', 'running', '-q', 'session').trim()
    assert.match(container, /^[0-9a-f]{12,64}$/u, 'Session must be running.')
    const startedAt = docker('inspect', '--format', '{{.State.StartedAt}}', container)
    assert.ok(Number.isFinite(Date.parse(startedAt)), 'Session must have a start time.')
    return { container, startedAt }
  }
  const beforeRollout = sessionSnapshot()
  process.env.REGISTRY_FUNCTIONS_BUNDLE = rolloutBundle
  if (providedLedger) stageLedgerRollout({ config, composeArgs, bundle, rolloutDigest, env: process.env })
  else process.env.REGISTRY_FUNCTIONS_BUNDLE_SHA256 = rolloutDigest
  scanLogs()
  try {
    compose('up', '--wait', '--wait-timeout', '60', '--no-deps', '--no-build', '--pull', 'never', '--force-recreate', 'application')
  } catch (error) {
    if (!providedLedger) throw error
    throw new Error('Could not replace the application for the ledger proof.')
  }
  const rolled = await servedMarker(200, 'The existing sign-in must reach the rolled function code.')
  assert.deepEqual(json(rolled), { revision: 'code-only-rollout' })
  if (process.env.REFERENCE_SERVICE_RUNTIME_IMAGE) {
    const attempt = registrationRequest()
    committedTimeout = await proveCommittedTimeout({
      ...(process.env.REFERENCE_SERVICE_RUNTIME_CRASH === '1'
        ? crashExercise() : {}),
      register: () => registrar.app(route + '/__reference-committed', attempt),
      read: () => registeredIds(registrar),
      correlate,
    })
  }
  if (providedLedger) {
    const hostAfterRollout = compose('ps', '-q', 'application').trim()
    assert.match(hostAfterRollout, /^[0-9a-f]{12,64}$/u, 'The replaced function host is not running.')
    assert.notEqual(hostAfterRollout, hostBeforeRollout, 'The rollout must replace the application container.')
    assert.deepEqual(await readStoredEntry(registrar), storedEntry, 'The replaced host must read the same store entry and version.')
  }
  assert.deepEqual(sessionSnapshot(), beforeRollout, 'A code-only rollout must keep the same Session container and start time.')
  assert.ok(registrar.cookies.get('__Host-registry-session') === sessionCookie, 'The original session cookie must remain in use.')
  assert.ok((await registeredIds(registrar)).includes(recordId), 'The original session must still authorize BReg reads after the rollout.')
  if (providedLedger) {
    let failure
    try {
      await proveRestoredRegistration(ledger)
    } catch (error) {
      failure = error
    }
    try {
      restoredContainers = ledger.stopRestored(compose)
    } catch (error) {
      failure ??= error
    }
    if (failure) throw failure
  }
  const codeOnlyRollout = { changedBundle: true, unchangedDeclaration: true, unchangedSession: true, existingSignIn: true }

  return { doors: 'proved', products: Object.keys(products).length, functionHost: forbidden.length,
    registrationReplay: { replies: [registered.status, replay.status], committed: 1 }, codeOnlyRollout,
    functionTimeouts, committedTimeout, hostFailure, journalRecovery }
}

const proofResult = await proveDoors().catch(error => {
  try {
    scanLogs(restoredContainers)
  } catch {
    // A partial restore can leave Compose inputs unavailable for this scan.
    console.error('The final ledger log scan also failed.')
  }
  throw error
})
scanLogs(restoredContainers)
console.log(JSON.stringify(proofResult))
