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
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { cookieLines, forbidden } from './door-probe.mjs'
import { eventually, proveFunctionTimeouts, proveHostFailure, proveJournalRecovery } from './live-function-faults.mjs'
import { json, referenceHost } from './reference-browser.mjs'

const [config, passwords, bundle, bundleDigest, appPort, issuerPort, ...composeArgs] = process.argv.slice(2)
const { Browser, compose } = referenceHost({ config, appPort, issuerPort, composeArgs })
const route = '/api/functions/register-business'
// The functions door as the function host's namespace reaches it in Compose.
const productsUrl = '127.0.0.1:8130'
const hostSocket = '/run/registry/functions/host.sock'
const applicationContainer = compose('ps', '-q', 'application').trim()
assert.match(applicationContainer, /^[0-9a-f]{12,64}$/u, 'The function host is not running.')
const probe = fileURLToPath(new URL('door-probe.mjs', import.meta.url))
const manifest = JSON.parse(readFileSync(join(bundle, 'manifest.json'), 'utf8'))
const { declarationDigest } = manifest
assert.match(declarationDigest, /^[0-9a-f]{64}$/u, 'The bundle manifest names no declaration digest.')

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

const registrar = new Browser()
await registrar.signIn('/apply/', 'reference-registrar', readFileSync(join(passwords, 'REGISTRAR_PASSWORD'), 'utf8').trim())
const sessionCookie = registrar.cookies.get('__Host-registry-session')
const recordsPath = '/registry/businesses/v1/records/businesses'
async function registeredIds() {
  const answer = await registrar.app(recordsPath, { headers: { 'Registry-Access-Profile': 'business-registrar' } })
  assert.equal(answer.status, 200, 'The registrar must be able to list the businesses.')
  const { items, pageInfo } = json(answer)
  assert.equal(pageInfo.nextCursor, null, 'The disposable register must fit on one page.')
  return items.map(record => record.recordId).sort()
}

const beforeRegistration = await registeredIds()
const registration = {
  method: 'POST', headers: { 'Idempotency-Key': randomUUID() },
  body: { legalName: 'Synthetic business for the door proof', registrationNumber: 'DOOR-' + randomUUID().slice(0, 8) },
}
const registered = await registrar.app(route, registration)
assert.equal(registered.status, 200, 'The function did not register the business.')
const { recordId } = json(registered)
assert.match(recordId, /^[0-9a-f-]{36}$/iu)
const replay = await registrar.app(route, registration)
assert.equal(replay.status, 200, 'The same attempt key must return a successful registration.')
assert.equal(json(replay).recordId, recordId, 'The retry must return the same committed Record.')
for (const response of [registered, replay]) assert.match(response.headers['registry-call-id'], /^[0-9a-f]{32}$/u)
assert.notEqual(registered.headers['registry-call-id'], replay.headers['registry-call-id'])
assert.deepEqual(await registeredIds(), [...beforeRegistration, recordId].sort(),
  'Two successful calls with one attempt key must add exactly one Record.')

const proveFaults = process.env.REFERENCE_JOURNAL_PROOF === 'true'
const journal = join(config, 'session/audit')
const functionTimeouts = proveFaults ? await proveFunctionTimeouts({
  appPort, config, browser: registrar, route,
  timeoutSeconds: manifest.functions.find(item => item.id === 'register-business').timeoutSeconds,
}) : undefined
const hostFailure = proveFaults ? await proveHostFailure({ browser: registrar, route, compose, journal }) : undefined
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
  let proof
  for (let attempt = 0; attempt < 50; attempt++) {
    proof = await registrar.app(route, {
      method: 'POST',
      body: { readPath: '/v1/records/businesses/' + encodeURIComponent(recordId), accessProfile: 'business-registrar' },
    })
    if (proof.status === 200) break
    await new Promise(resolve => setTimeout(resolve, 200))
  }
  assert.equal(proof.status, 200, 'The door probe did not answer in the function host\'s place.')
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

const rolloutBundle = process.env.REFERENCE_ROLLOUT_BUNDLE
const rolloutDigest = process.env.REFERENCE_ROLLOUT_SHA256
assert.ok(rolloutBundle, 'The runner must export a code-only rollout bundle.')
assert.match(rolloutDigest, /^[0-9a-f]{64}$/u)
assert.notEqual(rolloutDigest, bundleDigest, 'A code-only export must change the bundle digest.')
const rolledManifest = JSON.parse(readFileSync(join(rolloutBundle, 'manifest.json'), 'utf8'))
assert.equal(rolledManifest.declarationDigest, declarationDigest, 'The declaration digest must survive the code-only export.')
const marker = route + '/__reference-rollout'
const servedMarker = (status, detail) => eventually(async () => {
  const answer = await registrar.app(marker)
  if (answer.status === 503 && json(answer).code === 'function.not-started') return undefined
  assert.equal(answer.status, status, detail)
  return answer
}, detail)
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
process.env.REGISTRY_FUNCTIONS_BUNDLE_SHA256 = rolloutDigest
compose('up', '--wait', '--wait-timeout', '60', '--no-deps', '--no-build', '--pull', 'never', '--force-recreate', 'application')
const rolled = await servedMarker(200, 'The existing sign-in must reach the rolled function code.')
assert.deepEqual(json(rolled), { revision: 'code-only-rollout' })
assert.deepEqual(sessionSnapshot(), beforeRollout, 'A code-only rollout must keep the same Session container and start time.')
assert.ok(registrar.cookies.get('__Host-registry-session') === sessionCookie, 'The original session cookie must remain in use.')
assert.ok((await registeredIds()).includes(recordId), 'The original session must still authorize BReg reads after the rollout.')
const codeOnlyRollout = { changedBundle: true, unchangedDeclaration: true, unchangedSession: true, existingSignIn: true }

console.log(JSON.stringify({ doors: 'proved', products: Object.keys(products).length, functionHost: forbidden.length,
  registrationReplay: { replies: [registered.status, replay.status], committed: 1 }, codeOnlyRollout,
  functionTimeouts, hostFailure, journalRecovery }))
