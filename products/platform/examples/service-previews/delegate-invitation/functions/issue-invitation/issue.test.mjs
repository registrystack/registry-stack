import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { isDeepStrictEqual } from 'node:util'
import { RegistryError } from '@registrystack/client/core'
import { FunctionProblem } from '@registrystack/client/functions'
import { issueInvitation } from './issue.ts'

const party = '95fadb45-0176-4623-a5ea-094115934d51'
const attempt = '56847af7-d369-4923-bc92-7eb93723e45f'
const mandateUntil = '2099-01-01T00:00:00Z'
const details = { party, mandateUntil, accessProfile: 'resident' }
const person = { subject: 'verified-person', signInKind: 'citizen', claims: {} }
const caller = { kind: 'person', via: 'page', person }

function setup(t) {
  const calls = []
  const failures = []
  let logs = 0
  const log = () => { logs++ }
  for (const method of ['log', 'info', 'debug', 'warn', 'error']) t.mock.method(console, method, log)
  t.after(() => assert.equal(logs, 0))

  const ctx = {
    caller,
    signal: new AbortController().signal,
    log: { info: log, debug: log, warn: log, error: log },
    idempotencyKey: (...parts) => JSON.stringify([attempt, ...parts]),
    asCaller: { people: {
      async invoke(...args) {
        calls.push(args)
        if (failures.length) throw failures.shift()
        return { data: { results: { invitation: { recordId: 'private' } } } }
      },
    } },
  }
  const run = (body = details, key = attempt) => issueInvitation(new Request('https://app.example.test/api/functions/issue-invitation', {
    method: 'POST', headers: key === null ? {} : { 'Idempotency-Key': key }, body: JSON.stringify(body),
  }), ctx)
  return { ctx, calls, failures, run }
}

test('return only the grouped random code and send only its digest under the verified issuer', async t => {
  const { ctx, calls, run } = setup(t)
  const random = t.mock.method(crypto, 'getRandomValues')
  const response = await run({ ...details, issuedBy: 'forged', code: 'forged', codeDigest: 'forged' })
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  assert.equal(random.mock.callCount(), 1)
  const body = await response.json()
  assert.ok(isDeepStrictEqual(Object.keys(body), ['code']))
  assert.ok(/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$/u.test(body.code))
  const codeDigest = createHash('sha256').update(body.code.replaceAll('-', '')).digest('hex')

  // Compare as a boolean so even a failed assertion cannot print the code.
  assert.ok(isDeepStrictEqual(calls, [['issue-delegation-invitation', {
    party, mandateUntil, validDays: 7, issuedBy: person.subject, codeDigest,
  }, { accessProfile: 'resident', idempotencyKey: ctx.idempotencyKey('issue-invitation'), signal: ctx.signal }]]))
})

test('page sign-in admits the configured kinds and BReg checks the selected profile', async t => {
  const { ctx, calls, run } = setup(t)
  for (const signInKind of ['preview', 'resident', 'delegate', 'registrar']) {
    ctx.caller = { ...caller, person: { ...person, signInKind } }
    const accessProfile = signInKind === 'registrar' ? 'registrar' : 'resident'
    for (const validDays of [1, 30]) {
      assert.equal((await run({ ...details, accessProfile, validDays })).status, 200)
      const [, input, options] = calls.at(-1)
      assert.equal(input.validDays, validDays)
      assert.equal(options.accessProfile, accessProfile)
      assert.ok(options.idempotencyKey === ctx.idempotencyKey('issue-invitation'))
    }
  }
})

test('only a verified page person with a usable subject may issue', async t => {
  const { ctx, run, calls } = setup(t)
  for (const other of [
    { kind: 'service', via: 'machine' }, { kind: 'public', via: 'public' },
    { ...caller, via: 'agent' }, { ...caller, via: 'machine' },
    { ...caller, person: { ...person, signInKind: 'other' } },
    ...[undefined, '', 'x'.repeat(256)].map(subject => ({ ...caller, person: { ...person, subject } })),
  ]) {
    ctx.caller = other
    assert.equal((await run()).status, 403)
  }
  assert.equal(calls.length, 0)
})

test('require POST, a UUID attempt, an issuing profile, a party, a mandate and 1 to 30 whole days', async t => {
  const { ctx, run, calls } = setup(t)
  assert.equal((await issueInvitation(new Request('https://app.example.test/'), ctx)).status, 405)
  for (const key of [null, 'invalid']) assert.equal((await run(details, key)).status, 400)
  for (const body of [
    null, { ...details, accessProfile: undefined }, { ...details, accessProfile: 'delegate' },
    { ...details, party: undefined }, { ...details, party: 'invalid' },
    { ...details, mandateUntil: undefined }, { ...details, mandateUntil: '' }, { ...details, mandateUntil: 1 },
    ...[null, 0, 31, 1.5, '7'].map(validDays => ({ ...details, validDays })),
  ]) {
    assert.equal((await run(body)).status, 400)
  }
  assert.equal(calls.length, 0)
})

test('confirmed refusals and unavailable outcomes disclose neither code nor upstream details', async t => {
  const problem = { code: 'write.outside-boundary', detail: 'upstream-canary', traceId: 'private' }
  const refused = new RegistryError({ kind: 'refused', reason: 'refused', status: 403, problem, outcomeUnknown: false })
  const unknown = new RegistryError({ kind: 'unreachable', reason: 'timeout', problem, outcomeUnknown: true })
  const { ctx, calls, failures, run } = setup(t)
  for (const [failure, status, code, outcomeUnknown] of [
    [refused, 403, 'function.product-refused', false],
    [unknown, 502, 'function.issue-unavailable', true],
    [new Error('upstream-canary'), 502, 'function.issue-unavailable', true],
  ]) {
    failures.push(failure)
    await assert.rejects(run(), error => {
      assert.ok(error instanceof FunctionProblem)
      assert.equal(error.status, status)
      assert.ok(error.code === code)
      assert.ok(isDeepStrictEqual(error.extras, { outcomeUnknown }))
      assert.ok(!/upstream-canary|private|outside-boundary|[A-Z2-7]{4}(?:-?[A-Z2-7]{4}){3}/u.test(JSON.stringify(error)))
      return true
    })
  }
  ctx.signal = AbortSignal.abort()
  await assert.rejects(run(), error => error instanceof FunctionProblem && error.extras.outcomeUnknown === false)
  assert.equal(calls.length, 3)
})
