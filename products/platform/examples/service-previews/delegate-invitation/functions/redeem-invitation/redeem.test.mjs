import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { isDeepStrictEqual } from 'node:util'
import { RegistryError } from '@registrystack/client/core'
import { FunctionProblem } from '@registrystack/client/functions'
import { redeemInvitation } from './redeem.ts'

const party = '95fadb45-0176-4623-a5ea-094115934d51'
const invitation = '2064a88c-9918-4dd4-a099-c53413a9250b'
const attempt = '56847af7-d369-4923-bc92-7eb93723e45f'
const mandateUntil = '2099-01-01T00:00:00+00:00'
const person = { subject: 'verified-person', signInKind: 'citizen', claims: {} }
const caller = { kind: 'person', via: 'page', person }
const code = 'AB27'.repeat(4)
const codeDigest = createHash('sha256').update(code).digest('hex')
const accessProfile = 'delegation-redeemer'
const url = 'https://app.example.test/api/functions/redeem-invitation'

function refusal(status, code, outcomeUnknown = false) {
  return new RegistryError({
    kind: 'refused', reason: 'refused', status, outcomeUnknown,
    problem: { code, detail: 'upstream-canary', traceId: 'private' },
  })
}

test.beforeEach(t => {
  let logs = 0
  for (const method of ['log', 'info', 'debug', 'warn', 'error']) {
    t.mock.method(console, method, () => { logs++ })
  }
  t.after(() => assert.equal(logs, 0))
})

function setup({ lookupError, accountError = refusal(404, 'lookup.unresolved'), invokeError,
  issuedBy = 'issuer', abortAfter } = {}) {
  const calls = []
  const controller = new AbortController()
  let callerReads = 0
  const ctx = {
    caller,
    signal: controller.signal,
    log: console,
    idempotencyKey: (...parts) => JSON.stringify([attempt, ...parts]),
    get asCaller() {
      callerReads++
      throw new Error('Redeeming uses only service authority.')
    },
    asService: { people: {
      async call(operation, options) {
        calls.push([operation, options])
        if (calls.length === abortAfter) controller.abort()
        if (operation === 'records.person-account.lookup') {
          if (accountError) throw accountError
          return { data: { data: { recordId: 'account', revisionId: '1', domainData: {} } } }
        }
        if (lookupError) throw lookupError
        return { data: { data: { recordId: invitation, revisionId: '1', domainData: { party, issuedBy, mandateUntil } } } }
      },
      async invoke(...args) {
        calls.push(args)
        if (calls.length === abortAfter) controller.abort()
        if (invokeError) throw invokeError
        return { data: { results: { delegation: { recordId: 'private' } } } }
      },
    } },
  }
  const run = (body = { code }, key = attempt) => redeemInvitation(new Request(url, {
    method: 'POST', headers: key === null ? {} : { 'Idempotency-Key': key }, body: JSON.stringify(body),
  }), ctx)
  return { ctx, calls, run, callerReads: () => callerReads }
}

test('the service binds both lookups and the Action to the normalized digest, invitation and verified person', async () => {
  for (const signInKind of ['citizen', 'resident', 'delegate', 'registrar']) {
    const { ctx, calls, run, callerReads } = setup()
    ctx.caller = { ...caller, person: { ...person, signInKind } }
    const response = await run({
      code: signInKind === 'citizen' ? code : ' ' + code.toLowerCase().match(/.{4}/gu).join(' -') + ' ',
      principal: 'forged', party: 'forged', invitation: 'forged', mandateUntil: 'forged', codeDigest: 'forged',
    })
    assert.equal(response.status, 200)
    assert.ok(isDeepStrictEqual(await response.json(), { party }))
    assert.equal(callerReads(), 0)
    const { signal } = ctx
    const principal = person.subject
    const idempotencyKey = ctx.idempotencyKey('redeem-invitation', invitation)
    // Keep sensitive arguments out of assertion diagnostics.
    assert.ok(isDeepStrictEqual(calls, [
      ['records.delegation-invitation.lookup', {
        body: { selector: 'code-digest', values: { codeDigest } }, query: { accessProfile }, signal,
      }],
      ['records.person-account.lookup', {
        body: { selector: 'by-person-and-principal', values: { person: party, principal } },
        query: { accessProfile }, signal,
      }],
      ['redeem-delegation-invitation', { invitation, codeDigest, party, principal, mandateUntil },
        { accessProfile, idempotencyKey, signal }],
    ]))
  }
})

test('unknown, used, expired, self, account holder and overlapping invitations have one refusal after at least 500 ms', async () => {
  for (const [options, count] of [
    [{ lookupError: refusal(404, 'lookup.unresolved') }, 1], // unknown or digest already cleared
    [{ invokeError: refusal(412, 'precondition.failed') }, 3], // used concurrently or expired
    [{ issuedBy: person.subject }, 1],
    [{ accountError: null }, 2],
    [{ invokeError: refusal(409, 'membership.validity-overlap') }, 3],
  ]) {
    const { calls, run, callerReads } = setup(options)
    const started = performance.now()
    const response = await run()
    assert.ok(performance.now() - started >= 500)
    assert.equal(response.status, 422)
    assert.ok(Buffer.from(await response.arrayBuffer()).equals(Buffer.from('{"message":"The code could not be used."}')))
    assert.equal(calls.length, count)
    assert.equal(callerReads(), 0)
  }
})

test('only a verified page person with a usable subject may redeem', async () => {
  const { ctx, run, calls } = setup()
  for (const other of [
    { kind: 'service', via: 'machine' }, { kind: 'public', via: 'public' }, { kind: 'machine' },
    { ...caller, via: 'agent' }, { ...caller, via: 'machine' },
    ...['other', 'preview'].map(signInKind => ({ ...caller, person: { ...person, signInKind } })),
    ...[undefined, '', 'x'.repeat(256)].map(subject => ({ ...caller, person: { ...person, subject } })),
  ]) {
    ctx.caller = other
    assert.equal((await run()).status, 403)
  }
  assert.equal(calls.length, 0)
})

test('require POST, a UUID attempt and exactly 16 ASCII base32 characters apart from spaces and hyphens', async () => {
  const { ctx, run, calls } = setup()
  const get = await redeemInvitation(new Request(url), ctx)
  assert.equal(get.status, 405)
  assert.equal(get.headers.get('allow'), 'POST')
  for (const key of [null, 'invalid']) assert.equal((await run({ code }, key)).status, 400)
  for (const value of [
    undefined, 1, code.slice(1), code + 'A', code + '\n', code + '\t', code + '\u00a0',
    '0' + code.slice(1), '8' + code.slice(1), 'ſ' + code.slice(1), 'ß' + code.slice(2),
  ]) {
    assert.equal((await run({ code: value })).status, 400)
  }
  assert.equal(calls.length, 0)
})

test('only exact confirmed refusals are ordinary outcomes and late calls cannot start a write', async () => {
  for (const [options, count, outcomeUnknown] of [
    [{ lookupError: refusal(404, 'record.not-found') }, 1, false],
    [{ issuedBy: null }, 1, false],
    [{ accountError: refusal(404, 'record.not-found') }, 2, false],
    [{ accountError: refusal(403, 'authorization.refused') }, 2, false],
    [{ accountError: refusal(400, 'lookup.unresolved') }, 2, false],
    [{ invokeError: refusal(412, 'other') }, 3, false],
    [{ invokeError: refusal(409, 'precondition.failed') }, 3, false],
    [{ invokeError: refusal(409, 'membership.validity-overlap', true) }, 3, true],
    [{ invokeError: new Error('upstream-canary') }, 3, true],
    [{ abortAfter: 1 }, 1, false],
    [{ abortAfter: 2 }, 2, false],
    [{ abortAfter: 3 }, 3, true],
  ]) {
    const { run, calls } = setup(options)
    await assert.rejects(run(), error => {
      assert.ok(error instanceof FunctionProblem)
      assert.equal(error.status, 502)
      assert.ok(error.code === 'function.redeem-unavailable')
      assert.ok(isDeepStrictEqual(error.extras, { outcomeUnknown }))
      assert.ok(!/upstream-canary|private/u.test(JSON.stringify(error)))
      assert.ok(!JSON.stringify(error).includes(code))
      return true
    })
    assert.equal(calls.length, count)
  }
})
