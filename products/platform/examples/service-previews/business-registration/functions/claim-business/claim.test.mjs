import assert from 'node:assert/strict'
import { test } from 'node:test'
import { RegistryError } from '@registrystack/client/core'
import { claimBusiness } from './claim.ts'

const issuer = 'https://claimant.example.test'
const recordId = '95fadb45-0176-4623-a5ea-094115934d51'
const attempt = '56847af7-d369-4923-bc92-7eb93723e45f'
const details = { registrationNumber: 'BR-001', proof: 'ABCDEFGHIJ', subject: 'forged' }

function refusal(status, code) {
  return new RegistryError({
    kind: 'refused', reason: 'refused', status, outcomeUnknown: false,
    problem: { code, detail: 'upstream-canary', traceId: 'upstream-trace' },
  })
}

function setup({ lookupError, invokeError, signInKind = 'business-claimant', personIssuer = issuer,
  subject = 'verified-person', lateLookup = false, lookupMs = 20, invokeMs = 30 } = {}) {
  let now = 100
  const started = now
  const calls = []
  const controller = new AbortController()
  const ctx = {
    caller: { kind: 'person', via: 'page', person: { subject, issuer: personIssuer, signInKind, claims: {} } },
    signal: controller.signal,
    idempotencyKey: (...parts) => JSON.stringify([personIssuer, subject, attempt, ...parts]),
    asService: { businesses: {
      async call(operation, values) {
        calls.push([operation, values])
        now += lookupMs
        if (lateLookup) controller.abort()
        if (lookupError) throw lookupError
        return { data: { data: { recordId } } }
      },
      async invoke(action, input, values) {
        calls.push([action, input, values])
        now += invokeMs
        if (invokeError) throw invokeError
        return { data: { results: {} } }
      },
    } },
  }
  const clock = {
    now: () => now,
    sleep: async (ms, signal) => {
      assert.equal(signal, ctx.signal)
      now += ms
    },
  }
  const run = (body = details, key = attempt) => claimBusiness(new Request('https://app.example.test/api/functions/claim-business', {
    method: 'POST', headers: { 'idempotency-key': key }, body: JSON.stringify(body),
  }), ctx, clock)
  return { ctx, calls, run, elapsed: () => now - started }
}

test('ordinary refusals have identical status, raw bytes and minimum duration', async () => {
  const cases = [
    { lookupError: refusal(404, 'lookup.unresolved') },
    { invokeError: refusal(412, 'precondition.failed') }, // wrong
    { invokeError: refusal(412, 'precondition.failed') }, // cross-record
    { invokeError: refusal(412, 'precondition.failed') }, // spent
  ]
  const results = []
  for (const [index, options] of cases.entries()) {
    const { ctx, calls, run, elapsed } = setup(options)
    const response = await run(index === 2 ? { ...details, proof: 'KLMNOPQRST' } : details)
    results.push([response.status, Buffer.from(await response.arrayBuffer()), elapsed()])
    assert.equal(calls.length, index === 0 ? 1 : 2)
    assert.equal(calls[0][1].signal, ctx.signal)
    if (index > 0) assert.equal(calls[1][2].signal, ctx.signal)
  }
  const expected = [422, Buffer.from('{"message":"The business could not be claimed."}'), 500]
  assert.deepEqual(results, cases.map(() => expected))
  const slow = setup({ invokeError: refusal(412, 'precondition.failed'), invokeMs: 650 })
  assert.equal((await slow.run()).status, 422)
  assert.equal(slow.elapsed(), 670)
})

test('verified page identity binds the Action and its retry key', async () => {
  const first = setup()
  const second = setup()
  const preview = setup({ personIssuer: 'http://127.0.0.1:8137' })
  const neighbour = setup({ subject: 'another-person' })
  for (const fixture of [first, second, neighbour, preview]) {
    const response = await fixture.run()
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { recordId })
    assert.deepEqual(fixture.calls[0], ['records.business.lookup', {
      body: { selector: 'registration-number', values: { registrationNumber: 'BR-001' } },
      query: { accessProfile: 'business-claim-service' }, signal: fixture.ctx.signal,
    }])
    const [action, input, options] = fixture.calls[1]
    assert.equal(action, 'claim-business')
    assert.deepEqual(input, { businessId: recordId, proof: details.proof, principal: fixture.ctx.caller.person.subject })
    assert.equal(options.accessProfile, 'business-claim-service')
    assert.equal(options.signal, fixture.ctx.signal)
  }
  assert.equal(first.calls[1][2].idempotencyKey, second.calls[1][2].idempotencyKey)
  assert.notEqual(first.calls[1][2].idempotencyKey, neighbour.calls[1][2].idempotencyKey)
})

test('wrong sign-in kind, missing subject and invalid input cannot reach BReg', async () => {
  for (const config of [{ signInKind: 'registrar' }, { subject: '' }]) {
    const { run, calls } = setup(config)
    assert.equal((await run()).status, 403)
    assert.deepEqual(calls, [])
  }
  const { run, calls } = setup()
  for (const body of [null, { ...details, registrationNumber: 'X'.repeat(33) },
    { ...details, proof: 'ABCDEFGHIJ\n' }, { ...details, proof: 1234567890 }]) {
    assert.equal((await run(body)).status, 400)
  }
  assert.equal((await run(details, '')).status, 400)
  assert.deepEqual(calls, [])
})

test('a late lookup cannot dispatch an Action and unknown writes propagate', async () => {
  const late = setup({ lateLookup: true })
  await assert.rejects(late.run(), { code: 'function.claim-unavailable' })
  assert.equal(late.calls.length, 1)
  const unknown = new RegistryError({ kind: 'unreachable', reason: 'timeout', outcomeUnknown: true })
  await assert.rejects(setup({ invokeError: unknown }).run(), error => {
    assert.equal(error.code, 'function.claim-unavailable')
    assert.equal(error.extras.outcomeUnknown, true)
    return true
  })
  await assert.rejects(setup({ lookupError: refusal(403, 'authorization.refused') }).run(), error => {
    assert.equal(error.code, 'function.claim-unavailable')
    assert.equal(error.extras.outcomeUnknown, false)
    return true
  })
})
