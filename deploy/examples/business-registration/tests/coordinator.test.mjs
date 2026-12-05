import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { generateKeyPairSync, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { proveCoordinator } from '../coordinator/prove.mjs'

const yamlModule = process.env.REFERENCE_YAML_MODULE
// A run that requires the staged workflow check sets REFERENCE_YAML_REQUIRED, so a missing
// yaml package fails that check instead of skipping it.
const yamlRequired = process.env.REFERENCE_YAML_REQUIRED === '1'

const workflow = 'reference-coordinator'
const workflowRevision = 'sha256:' + '1'.repeat(64)
const runId = '74289567-e3f1-4746-abc9-56655cd1dc04'
const issuer = 'https://identity.reference.test:9443'
const identity = { workflow, workflowRevision, runId }
// register-business's own answer to the Coordinator: a caller that is not a person gets 403
// with no body, which the workflow records with an empty message.
const functionAnswer = { functionStatus: 403, functionMessage: '' }
const output = { issuer, ...functionAnswer }
const finished = {
  ...identity, state: 'finished', outcome: 'issuer-checked', output,
  uncertain: false, restoreReviewRequired: false,
}
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })

function fixture(statuses = [{ ...identity, state: 'running' }, finished], refusal = 401) {
  const calls = []
  async function fetch(url, options) {
    assert.equal(url.origin, 'http://127.0.0.1:8108')
    assert.equal(options.redirect, 'error')
    assert.ok(options.signal instanceof AbortSignal)
    calls.push([options.method, url.pathname, Boolean(options.headers.Authorization)])
    if (url.pathname === '/ready') {
      return Response.json({ ready: true, posture: 'production', developmentSettings: [] })
    }
    if (!options.headers.Authorization) return Response.json({}, { status: refusal })
    const [header, claims, signature] = options.headers.Authorization.slice('Bearer '.length).split('.')
    assert.ok(verify('sha256', Buffer.from(header + '.' + claims), publicKey, Buffer.from(signature, 'base64url')))
    const { iss, aud, sub, client_id, scope, iat, exp } = JSON.parse(Buffer.from(claims, 'base64url'))
    assert.equal(iss, 'https://coordinator-fixture.reference.test')
    assert.equal(aud, 'urn:example:reference-coordinator')
    assert.equal(sub, 'reference-coordinator-producer')
    assert.equal(client_id, sub)
    assert.equal(scope, 'coordinator:reference')
    assert.equal(exp - iat, 120)
    if (url.pathname === '/v1/workflows/' + workflow) return Response.json({ workflow, workflowRevision })
    if (url.pathname === '/v1/runs') {
      assert.equal(options.method, 'POST')
      assert.match(options.headers['Idempotency-Key'], /^[a-f0-9-]{36}$/u)
      assert.deepEqual(JSON.parse(options.body), { workflow, workflowRevision, input: {} })
      return Response.json({ ...identity, state: 'running' })
    }
    assert.equal(url.pathname, '/v1/runs/' + runId)
    assert.equal(options.method, 'GET')
    return Response.json(statuses.length > 1 ? statuses.shift() : statuses[0])
  }
  return { calls, run: () => proveCoordinator(privateKey, { fetch, pause: async () => {} }) }
}

test('requires a separate authenticated read of the exact completed run', async () => {
  const { calls, run } = fixture()
  assert.deepEqual(await run(), finished)
  assert.deepEqual(calls, [
    ['GET', '/ready', false],
    ['GET', '/v1/workflows/' + workflow, true],
    ['POST', '/v1/runs', true],
    ['GET', '/v1/runs/' + runId, false],
    ['GET', '/v1/runs/' + runId, true],
    ['GET', '/v1/runs/' + runId, true],
  ])
})

test('refuses mismatched, unauthenticated, ambiguous or nonterminal evidence', async () => {
  await assert.rejects(fixture([finished], 200).run, /unauthenticated run read/u)
  for (const change of [
    { runId: '51289567-e3f1-4746-abc9-56655cd1dc04' }, { workflow: 'other' },
    { workflowRevision: 'sha256:' + '2'.repeat(64) },
  ]) {
    await assert.rejects(fixture([{ ...finished, ...change }]).run, /different run/u)
  }
  for (const change of [{ outcome: 'other' }, { output: {} }, { output: { issuer } },
    { output: { ...output, extra: true } }, { output: { ...output, functionStatus: 200 } },
    { output: { ...output, functionMessage: 'Sign in to continue.' } },
    { uncertain: true }, { restoreReviewRequired: true }]) {
    await assert.rejects(fixture([{ ...finished, ...change }]).run, /expected completion/u)
  }
  assert.deepEqual(await fixture([{ ...finished, extraRuntimeData: 'excluded' }]).run(), finished)
  await assert.rejects(fixture([{ ...finished, state: 'failed' }]).run, /state failed/u)
  const { calls, run } = fixture([{ ...identity, state: 'running' }])
  await assert.rejects(run, /completion deadline/u)
  assert.equal(calls.filter(([method]) => method === 'POST').length, 1)
  assert.ok(calls.length < 50)
})

test('names the step a run stopped or waits at, and the status the function answered', async () => {
  await assert.rejects(fixture([{ ...identity, state: 'attention', step: 'call', uncertain: true }]).run,
    { message: 'Coordinator run reached state attention at step call.' })
  await assert.rejects(fixture([{ ...identity, state: 'running', step: 'call' }]).run,
    { message: 'Coordinator did not finish within the completion deadline; the run waits at step call.' })
  await assert.rejects(fixture([{ ...finished, output: { ...output, functionStatus: 401 } }]).run,
    { message: 'Coordinator did not return the expected completion; the function answered HTTP 401.' })
  // Only a step identifier is printed, never other run data.
  await assert.rejects(fixture([{ ...identity, state: 'failed', step: 'Bearer secret' }]).run,
    { message: 'Coordinator run reached state failed.' })
  await assert.rejects(fixture([{ ...finished, output: { ...output, functionStatus: '401 secret' } }]).run,
    { message: 'Coordinator did not return the expected completion.' })
})

test('the workflow calls the bundle function through the host relay with the prepared key', {
  skip: !yamlModule && !yamlRequired,
}, async () => {
  assert.ok(yamlModule, 'Set REFERENCE_YAML_MODULE to the staged yaml package: this run requires the workflow check.')
  const { parse } = await import(pathToFileURL(yamlModule))
  const read = path => parse(readFileSync(new URL('../' + path, import.meta.url), 'utf8'))
  const { connections } = read('coordinator/runtime.yaml')
  // The products' relay listens on 127.0.0.1:8301 for the host's Coordinator
  // listener, which serves each function at /api/functions/<name>, and prepare.mjs
  // writes the serving Coordinator's function-host-key.
  assert.deepEqual(connections['function-host'], {
    type: 'service-function', baseUrl: 'http://127.0.0.1:8301/api/', function: 'register-business',
    hostKeyRef: 'secret:file/function-host-key', responseSchema: { type: 'object' },
  })
  const { operations, workflow: steps } = read('coordinator/workflow/workflow.yaml')
  assert.deepEqual(Object.values(operations).filter(operation => operation.uses === 'service.invoke-function/v1')
    .map(({ connection, serviceFunction }) => [connection, serviceFunction]), [['function-host', 'register-business']])
  const manifest = JSON.parse(readFileSync(new URL('bundle/manifest.json', import.meta.url), 'utf8'))
  assert.ok(manifest.functions.some(({ id }) => id === 'register-business'))
  assert.deepEqual(Object.keys(steps.outcomes['issuer-checked'].properties).sort(),
    Object.keys(output).sort())
})

// The overlay's readiness probe, run from the products' namespace before the proof, by the
// runner and the guide alike. A stand-in listener answers as the host's Coordinator listener
// does to a call without the host key, which host.test.mjs pins on the host itself.
const readinessProbe = fileURLToPath(new URL('../coordinator/function-host-ready.mjs', import.meta.url))
const probe = (origin, seconds) => new Promise(resolve => {
  execFile(process.execPath, [readinessProbe, origin, String(seconds)], (error, stdout, stderr) =>
    resolve({ code: error?.code ?? 0, stdout, stderr }))
})

async function listener(t, status) {
  const calls = []
  const server = createServer((request, response) => {
    const chunks = []
    request.on('data', chunk => chunks.push(chunk))
    request.on('end', () => {
      calls.push([request.method, request.url, request.headers.authorization ?? null, Buffer.concat(chunks).length])
      response.writeHead(status).end()
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  return { origin: 'http://127.0.0.1:' + server.address().port, calls }
}

test('the readiness probe passes once the listener refuses a call without the host key', async t => {
  const { origin, calls } = await listener(t, 401)
  assert.deepEqual(await probe(origin, 5), { code: 0, stdout: '', stderr: '' })
  // One call that names the function and carries no key and no body, so no function runs.
  assert.deepEqual(calls, [['POST', '/api/functions/register-business', null, 0]])
})

test('the readiness probe fails within its deadline for a listener that never answers 401', async t => {
  const { origin } = await listener(t, 200)
  // A port whose listener has closed answers nothing.
  const closed = createServer()
  await new Promise(resolve => closed.listen(0, '127.0.0.1', resolve))
  const port = closed.address().port
  await new Promise(resolve => closed.close(resolve))
  for (const [target, failure] of [[origin, 'HTTP 200'], ['http://127.0.0.1:' + port, 'ECONNREFUSED']]) {
    const started = Date.now()
    const result = await probe(target, 1)
    assert.deepEqual(result, {
      code: 1, stdout: '', stderr: "The function host's Coordinator listener did not answer 401: " + failure + '\n',
    }, target)
    assert.ok(Date.now() - started < 4000, target)
  }
})
