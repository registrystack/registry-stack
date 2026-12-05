import assert from 'node:assert/strict'
import { generateKeyPairSync, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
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
// register-business's own answer to the Coordinator, whose command key is not
// the UUID attempt key a person's page sends.
const functionAnswer = { functionStatus: 400, functionMessage: 'Send the registration attempt key.' }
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
  // listener, and prepare.mjs writes the serving Coordinator's function-host-key.
  assert.deepEqual(connections['function-host'], {
    type: 'service-function', baseUrl: 'http://127.0.0.1:8301/', function: 'register-business',
    hostKeyRef: 'secret:file/function-host-key', responseSchema: { type: 'object' },
  })
  const { operations, workflow: steps } = read('coordinator/workflow/workflow.yaml')
  assert.deepEqual(Object.values(operations).filter(operation => operation.uses === 'service.invoke-function/v1')
    .map(({ connection, serviceFunction }) => [connection, serviceFunction]), [['function-host', 'register-business']])
  const manifest = JSON.parse(readFileSync(new URL('bundle/manifest.json', import.meta.url), 'utf8'))
  assert.ok(manifest.functions.includes('register-business'))
  assert.deepEqual(Object.keys(steps.outcomes['issuer-checked'].properties).sort(),
    Object.keys(output).sort())
})
