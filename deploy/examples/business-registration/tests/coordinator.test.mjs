import assert from 'node:assert/strict'
import { generateKeyPairSync, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { checkMachineDoor } from '../coordinator/machine-door-proof.mjs'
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
const functionAnswer = { functionStatus: 200, functionMessage: 'Coordinator admitted by Session.' }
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
    { output: { ...output, extra: true } }, { output: { ...output, functionStatus: 403 } },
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

test('Coordinator admission is declared only for the machine-door proof function', {
  skip: !yamlModule && !yamlRequired,
}, async () => {
  assert.ok(yamlModule, 'Set REFERENCE_YAML_MODULE to the staged yaml package.')
  const { parse } = await import(pathToFileURL(yamlModule))
  const read = path => parse(readFileSync(new URL('../' + path, import.meta.url), 'utf8'))
  const { connections } = read('coordinator/runtime.yaml')
  const connection = connections['function-host']
  const { functions } = read('coordinator/session-functions.yaml')
  assert.equal(connection.baseUrl, 'https://127.0.0.1:8443/api/machine/')
  assert.equal(connection.function, 'coordinator-check')
  assert.ok(!('hostKeyRef' in connection))
  const { clientId, resource, scopes } = connection.authorization
  assert.equal(resource, functions.machineAudience)
  assert.deepEqual(scopes, ['function:coordinator-check'])
  assert.deepEqual(functions.entries['coordinator-check'].callers, {
    coordinator: [{ clientId }], machine: [{ clientId: 'register-business-functions-caller' }],
  })
  assert.deepEqual(functions.entries['register-business'].callers, { page: { signIns: ['registrar'] } })
  assert.deepEqual(functions.entries['machine-only-check'].callers, {
    machine: [{ clientId: 'register-business-functions-caller' }],
  })
  const { operations, workflow: steps } = read('coordinator/workflow/workflow.yaml')
  assert.deepEqual(Object.values(operations).filter(operation => operation.uses === 'service.invoke-function/v1')
    .map(({ connection, serviceFunction }) => [connection, serviceFunction]), [['function-host', 'coordinator-check']])
  assert.deepEqual(Object.keys(steps.outcomes['issuer-checked'].properties).sort(), Object.keys(output).sort())
})

test('the live machine-door probe distinguishes page-only lookup, scope, membership and a write missing its key', async () => {
  const calls = []
  const door = async (url, init) => {
    calls.push([new URL(url).pathname, init.method, init.headers])
    if (calls.length === 1) return Response.json({ code: 'session.not-found' }, { status: 404 })
    if (calls.length <= 3) return Response.json({ code: 'session.refused' }, { status: 401 })
    if (calls.length === 4) return Response.json({ code: 'session.refused', detail: 'Missing idempotency-key.' }, { status: 400 })
    return new Response(null, { status: 204 })
  }
  await checkMachineDoor('synthetic-coordinator', 'synthetic-unlisted', 'synthetic-default', door)
  const [[page, method, pageHeaders], [wrongScope, , wrongScopeHeaders], [unlisted, , unlistedHeaders],
    [machine, write, machineHeaders], [allowed, , allowedHeaders]] = calls
  assert.deepEqual([page, method, wrongScope, unlisted, machine, write], [
    '/api/machine/functions/register-business', 'POST', '/api/machine/functions/coordinator-check',
    '/api/machine/functions/machine-only-check', '/api/machine/functions/machine-only-check', 'POST',
  ])
  assert.equal(pageHeaders.authorization, 'Bearer synthetic-coordinator')
  assert.ok(pageHeaders['idempotency-key'])
  assert.equal(wrongScopeHeaders.authorization, 'Bearer synthetic-unlisted')
  assert.equal(unlistedHeaders.authorization, 'Bearer synthetic-unlisted')
  for (const name of ['idempotency-key', 'registry-run-id', 'registry-run-step', 'registry-run-attempt', 'registry-run-timeout']) {
    assert.ok(unlistedHeaders[name], name)
  }
  assert.equal(machineHeaders.authorization, 'Bearer synthetic-default')
  assert.equal(machineHeaders['idempotency-key'], undefined)
  assert.equal(allowed, machine)
  assert.ok(allowedHeaders['idempotency-key'])
  assert.equal(allowedHeaders.authorization, machineHeaders.authorization)
  await assert.rejects(checkMachineDoor('synthetic-coordinator', 'synthetic-unlisted', 'synthetic-default',
    async () => new Response()), /must treat a page-only function as not found/u)
})
