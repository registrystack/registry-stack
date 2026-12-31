import assert from 'node:assert/strict'
import test from 'node:test'
import { deriveFunctionKey } from '../functions/key.ts'
import { expectRetrySafe, fakeContext } from '../functions/testing.ts'

const request = () => new Request('http://127.0.0.1/api/functions/renew', {
  method: 'POST', body: 'example', headers: { 'idempotency-key': 'test-call-key' },
})

test('function test contexts expose deterministic defaults and refuse unstubbed product operations', async () => {
  const ctx = fakeContext('renew', { asCaller: { records: { list: async () => ({ items: [] }) } } })
  assert.equal(ctx.basePath, '/api/functions/renew')
  // @ts-expect-error function contexts have no workflow run
  assert.equal(ctx.run, undefined)
  assert.match(ctx.idempotencyKey('change', 'record'), /^[0-9a-f]{64}$/u)
  assert.deepEqual(await ctx.asCaller.records!.list!(), { items: [] })
  assert.throws(() => ctx.asCaller.records!.get!(), /asCaller.records.get is not stubbed/u)
  assert.throws(() => ctx.asService.notifications!.send!(), /asService.notifications.send is not stubbed/u)
})

test('a function test context acts in the person\'s own name unless the test names a party', () => {
  assert.equal(fakeContext('renew').chosenParty(), null)
  const party = { register: 'urn:example:companies', party: '6f1c7a52-3c1d-4c0a-9a43-0b7c5a1f2e10' }
  assert.deepEqual(fakeContext('renew', { chosenParty: () => party }).chosenParty(), party)
})

test('a function test context refuses a chosen party where a real call does', () => {
  const caller = { kind: 'service', via: 'machine', role: null, clientId: 'batch' } as const
  assert.throws(() => fakeContext('renew', { caller }).chosenParty(), { name: 'FunctionProblem', code: 'function.party-unknown' })
})

test('function test contexts default to no connections and accept test endpoints', () => {
  assert.deepEqual(fakeContext('renew').connections, {})
  const mainframe = { host: 'fixture.example', port: 3270 }
  assert.deepEqual(fakeContext('renew', { connections: { mainframe } }).connections, { mainframe })
})

test('a webhook test context keys its writes on the event as the binding does', () => {
  const caller = { kind: 'service', via: 'webhook', role: null, clientId: 'webhook' } as const
  const delivery = (eventId: string, callId: string) => fakeContext('paid', {
    caller, callId, webhook: { eventId, receivedAt: new Date('2026-12-16T10:11:12.345Z'), delivery: 'inline' },
  })
  const first = delivery('evt_1', 'a'.repeat(32))
  assert.equal(first.webhook?.receivedAt.toISOString(), '2026-12-16T10:11:12.345Z')
  assert.equal(first.idempotencyKey('settle', 7), deriveFunctionKey('test-service', 'paid',
    JSON.stringify(['service', 'webhook', 'webhook', null]), 'webhook:evt_1', 'settle', 7))
  assert.equal(delivery('evt_1', 'b'.repeat(32)).idempotencyKey('settle', 7), first.idempotencyKey('settle', 7))
  assert.notEqual(delivery('evt_2', 'a'.repeat(32)).idempotencyKey('settle', 7), first.idempotencyKey('settle', 7))
  assert.equal(fakeContext('renew').webhook, undefined)
})

test('retry safety runs twice with one call key, independent request streams and the same derived keys', async () => {
  const keys: string[] = []
  const seen: string[] = []
  await expectRetrySafe(async (incoming, ctx) => {
    seen.push(incoming.headers.get('idempotency-key')!, await incoming.text())
    keys.push(ctx.idempotencyKey('update', 7))
    return Response.json({ ok: true })
  }, request())
  assert.deepEqual(seen, ['test-call-key', 'example', 'test-call-key', 'example'])
  assert.equal(keys.length, 2)
  assert.equal(keys[0], keys[1])
  let attempts = 0
  await assert.rejects(expectRetrySafe(() => Response.json({ attempt: ++attempts }), request()), /different answers/u)
})

test('retry safety gives the same caller a different trace ID on the second delivery', async () => {
  const caller = fakeContext('renew', { callId: 'b'.repeat(32), callKey: 'test-call-key' })
  const traces: string[] = []
  await expectRetrySafe((incoming, ctx) => {
    traces.push(ctx.callId)
    assert.equal(ctx.caller, caller.caller)
    assert.equal(ctx.idempotencyKey('change'), caller.idempotencyKey('change'))
    assert.equal(incoming.headers.get('idempotency-key'), 'test-call-key')
    return new Response(null, { status: 204 })
  }, request(), caller)
  assert.equal(new Set(traces).size, 2)
  assert.ok(traces.every(id => /^[0-9a-f]{32}$/u.test(id)))
  await assert.rejects(expectRetrySafe((_incoming, ctx) => Response.json({ key: ctx.callId }), request()), /different answers/u)
})

test('retry safety keeps methods from a supplied context prototype', async () => {
  const { idempotencyKey, ...state } = fakeContext('renew', { callKey: 'test-call-key' })
  class SuppliedContext {
    label = 'captured'
    idempotencyKey() { return idempotencyKey(this.label) }
  }
  const context = Object.assign(new SuppliedContext(), state)
  const ids: string[] = []
  await expectRetrySafe((_incoming, ctx) => {
    ids.push(ctx.callId)
    return Response.json({ key: ctx.idempotencyKey('unused') })
  }, request(), context)
  assert.equal(new Set(ids).size, 2)
})

test('retry safety preserves own fields in object rest', async () => {
  const context = fakeContext('renew', { callKey: 'test-call-key' })
  const { callId: _callId, ...expected } = context
  await expectRetrySafe((_incoming, ctx) => {
    const { callId: _attemptId, ...actual } = ctx
    assert.deepEqual(Object.keys(actual), Object.keys(expected))
    assert.equal(actual.caller, expected.caller)
    assert.equal(actual.asCaller, expected.asCaller)
    assert.equal(actual.deadline, expected.deadline)
    return new Response(null, { status: 204 })
  }, request(), context)
})

test('retry safety preserves the receiver of methods that use a private field', async () => {
  const { idempotencyKey, ...state } = fakeContext('renew', { callKey: 'test-call-key' })
  class SuppliedContext {
    #label = 'captured'
    idempotencyKey(label: string) { return idempotencyKey(this.#label, label) }
  }
  const context = Object.assign(new SuppliedContext(), state)
  await expectRetrySafe((_incoming, ctx) => Response.json({ key: ctx.idempotencyKey('first') }), request(), context)
})
