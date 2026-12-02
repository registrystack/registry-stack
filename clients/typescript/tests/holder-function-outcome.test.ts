import assert from 'node:assert/strict'
import test from 'node:test'
import { RegistryError } from '../core.ts'
import { createHolderActionHandler, type HolderOutcome } from '../holder-function.ts'

// The outcome hook gives an operator the failure class and the attempt key of
// every answer, never a submitted value, a prepared value or the credential.
const route = '/api/functions/register-business'
const attemptId = '6c0e4c3d-1d0b-4c55-9d43-4ad2a3b3a1f7'
const credential = 'synthetic-registrar-credential'
const submission = { legalName: ' Harbour Bicycle Cooperative ', registrationNumber: 'br-2026-001' }
const recordId = '00000000-0000-4000-8000-000000000001'

type Input = { legalName: string; registrationNumber: string }

function exact(value: unknown): Input | undefined {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
  const { legalName, registrationNumber, ...rest } = value as Record<string, unknown>
  if (Object.keys(rest).length || typeof legalName !== 'string' || typeof registrationNumber !== 'string') return undefined
  return { legalName, registrationNumber }
}

function request(options: { path?: string; authorization?: string | null; body?: unknown; key?: string; signal?: AbortSignal } = {}) {
  const { path = route, authorization = 'Bearer ' + credential, body = submission, key = attemptId.toUpperCase(), signal } = options
  const headers = new Headers({ 'Content-Type': 'application/json', 'Idempotency-Key': key })
  if (authorization !== null) headers.set('Authorization', authorization)
  return new Request('https://service.test' + path, { method: 'POST', headers, body: JSON.stringify(body), signal })
}

function setup({
  prepare = (value: Input) => ({ legalName: value.legalName.trim(), registrationNumber: value.registrationNumber.toUpperCase() }),
  invoke = async () => ({ recordId, revision: 1 }),
  preparationTimeoutMs = 1000,
}: {
  prepare?: (value: Input, options: { signal: AbortSignal }) => unknown
  invoke?: () => Promise<{ recordId: string; revision: number }>
  preparationTimeoutMs?: number
} = {}) {
  const outcomes: HolderOutcome[] = []
  const handle = createHolderActionHandler<Input, Input>({
    kind: 'create',
    path: route,
    preparationTimeoutMs,
    parseSubmission: value => {
      const parsed = exact(value)
      return parsed && { preparation: parsed }
    },
    parsePreparation: exact,
    invoke,
  }, prepare, { onOutcome: outcome => { outcomes.push(outcome) } })
  return { handle, outcomes }
}

function refusal(status: number, code: string) {
  return new RegistryError({ kind: 'refused', reason: 'status', status, outcomeUnknown: false, problem: { code } })
}

test('a successful create reports its class, attempt key and status', async () => {
  const { handle, outcomes } = setup()
  assert.equal((await handle(request())).status, 200)
  assert.deepEqual(outcomes, [{ class: 'succeeded', attemptKey: attemptId, status: 200 }])
})

test('each refusal before preparation reports its class', async () => {
  for (const [label, options, expected] of [
    ['unknown route', { path: '/api/functions/other' }, { class: 'request-refused', attemptKey: undefined, status: 404 }],
    ['no bearer', { authorization: null }, { class: 'unauthenticated', attemptKey: undefined, status: 401 }],
    ['bad attempt key', { key: 'not-a-key' }, { class: 'request-refused', attemptKey: undefined, status: 400 }],
    ['undeclared submission', { body: { legalName: 'x' } }, { class: 'request-refused', attemptKey: attemptId, status: 400 }],
  ] as const) {
    await test(label, async () => {
      const { handle, outcomes } = setup()
      const response = await handle(request(options))
      assert.equal(response.status, expected.status)
      assert.deepEqual(outcomes, [expected])
    })
  }
})

test('a preparation failure, refusal, deadline and cancellation are told apart', async () => {
  const thrown = setup({ prepare: () => { throw new Error('synthetic function failure') } })
  assert.equal((await thrown.handle(request())).status, 502)
  assert.deepEqual(thrown.outcomes, [{ class: 'preparation-failed', attemptKey: attemptId, status: 502 }])

  const projected = setup({ prepare: () => ({ owner: 'someone-else' }) })
  assert.equal((await projected.handle(request())).status, 502)
  assert.deepEqual(projected.outcomes, [{ class: 'preparation-refused', attemptKey: attemptId, status: 502 }])

  const late = setup({ preparationTimeoutMs: 20, prepare: () => new Promise(() => {}) })
  assert.equal((await late.handle(request())).status, 502)
  assert.deepEqual(late.outcomes, [{ class: 'preparation-deadline', attemptKey: attemptId, status: 502 }])

  const controller = new AbortController()
  const cancelled = setup({ prepare: () => { controller.abort(); return new Promise(() => {}) } })
  assert.equal((await cancelled.handle(request({ signal: controller.signal }))).status, 502)
  assert.deepEqual(cancelled.outcomes, [{ class: 'cancelled', attemptKey: attemptId, status: 502 }])
})

test('a product refusal and an unresolved answer report their class and status', async () => {
  const refused = setup({ invoke: () => Promise.reject(refusal(412, 'precondition.failed')) })
  assert.equal((await refused.handle(request())).status, 412)
  assert.deepEqual(refused.outcomes, [{ class: 'product-refused', attemptKey: attemptId, status: 412 }])

  const lost = setup({ invoke: () => Promise.reject(new Error('synthetic lost receipt')) })
  assert.equal((await lost.handle(request())).status, 502)
  assert.deepEqual(lost.outcomes, [{ class: 'unresolved', attemptKey: attemptId, status: 502 }])

  const spent = setup({ invoke: () => Promise.reject(refusal(409, 'idempotency.key-reused')) })
  assert.equal((await spent.handle(request())).status, 409)
  assert.deepEqual(spent.outcomes, [{ class: 'unresolved', attemptKey: attemptId, status: 409 }])
})

test('an outcome never carries a submitted or prepared value or the credential', async () => {
  const outcomes: HolderOutcome[] = []
  for (const options of [
    {},
    { prepare: () => { throw new Error(submission.legalName) } },
    { invoke: () => Promise.reject(new Error(credential)) },
  ]) {
    const run = setup(options)
    await run.handle(request())
    outcomes.push(...run.outcomes)
  }
  const recorded = JSON.stringify(outcomes)
  for (const value of [credential, submission.legalName.trim(), submission.registrationNumber, 'BR-2026-001', recordId]) {
    assert.ok(!recorded.includes(value), value)
  }
  for (const outcome of outcomes) {
    assert.deepEqual(Object.keys(outcome).sort(), ['attemptKey', 'class', 'status'])
  }
})

test('a failing outcome hook leaves the answer unchanged and is logged', async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const handle = createHolderActionHandler<Input, Input>({
    kind: 'create',
    path: route,
    preparationTimeoutMs: 1000,
    parseSubmission: value => {
      const parsed = exact(value)
      return parsed && { preparation: parsed }
    },
    parsePreparation: exact,
    invoke: async () => ({ recordId, revision: 1 }),
  }, value => value, { onOutcome: () => { throw new Error('synthetic hook failure') } })
  const response = await handle(request())
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { recordId })
  assert.equal(logged.mock.callCount(), 1)
  assert.deepEqual(logged.mock.calls[0]?.arguments, ['The holder outcome hook failed.'])
})

test('an async outcome hook that rejects leaves the answer unchanged and is logged', async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const unhandled: unknown[] = []
  const listener = (reason: unknown) => { unhandled.push(reason) }
  process.on('unhandledRejection', listener)
  t.after(() => { process.off('unhandledRejection', listener) })
  const handle = createHolderActionHandler<Input, Input>({
    kind: 'create',
    path: route,
    preparationTimeoutMs: 1000,
    parseSubmission: value => {
      const parsed = exact(value)
      return parsed && { preparation: parsed }
    },
    parsePreparation: exact,
    invoke: async () => ({ recordId, revision: 1 }),
  }, value => value, { onOutcome: async () => { throw new Error('synthetic async hook failure') } })
  const response = await handle(request())
  assert.equal(response.status, 200)
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(unhandled, [])
  assert.equal(logged.mock.callCount(), 1)
  assert.deepEqual(logged.mock.calls[0]?.arguments, ['The holder outcome hook failed.'])
})

test('a target binding reports its classes', async () => {
  const licenceId = '00000000-0000-4000-8000-000000000002'
  type Renewal = { newExpiresOn: string }
  const renewal = (value: unknown): Renewal | undefined => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
    const { newExpiresOn, ...rest } = value as Record<string, unknown>
    return Object.keys(rest).length || typeof newExpiresOn !== 'string' ? undefined : { newExpiresOn }
  }
  const run = async (body: unknown, invoke: () => Promise<{ recordId: string }>) => {
    const outcomes: HolderOutcome[] = []
    const handle = createHolderActionHandler<Renewal, Renewal>({
      kind: 'target',
      path: route,
      preparationTimeoutMs: 1000,
      parseSubmission: value => {
        if (value === null || typeof value !== 'object') return undefined
        const { recordId: id, ifMatch, preparation } = value as Record<string, unknown>
        const parsed = renewal(preparation)
        return typeof id === 'string' && typeof ifMatch === 'string' && parsed
          ? { recordId: id, ifMatch, preparation: parsed } : undefined
      },
      parsePreparation: renewal,
      invoke,
    }, value => value, { onOutcome: outcome => { outcomes.push(outcome) } })
    const response = await handle(request({ body }))
    return { status: response.status, outcomes }
  }
  const submission = { recordId: licenceId, ifMatch: '"r1"', preparation: { newExpiresOn: '2027-01-01' } }
  assert.deepEqual(await run(submission, async () => ({ recordId: licenceId })),
    { status: 200, outcomes: [{ class: 'succeeded', attemptKey: attemptId, status: 200 }] })
  assert.deepEqual(await run({ ...submission, ifMatch: 'weak' }, async () => ({ recordId: licenceId })),
    { status: 400, outcomes: [{ class: 'request-refused', attemptKey: attemptId, status: 400 }] })
  assert.deepEqual(await run(submission, () => Promise.reject(refusal(412, 'precondition.failed'))),
    { status: 412, outcomes: [{ class: 'product-refused', attemptKey: attemptId, status: 412 }] })
  assert.deepEqual(await run(submission, async () => ({ recordId })),
    { status: 502, outcomes: [{ class: 'unresolved', attemptKey: attemptId, status: 502 }] })
})

test('the outcome option is optional and checked', () => {
  const binding = {
    kind: 'create' as const,
    path: route,
    preparationTimeoutMs: 1000,
    parseSubmission: () => undefined,
    parsePreparation: exact,
    invoke: async () => ({ recordId, revision: 1 }),
  }
  assert.equal(typeof createHolderActionHandler<Input, Input>(binding, value => value), 'function')
  assert.throws(
    () => createHolderActionHandler<Input, Input>(binding, value => value, { onOutcome: 'log' as never }),
    /outcome hook/,
  )
})
