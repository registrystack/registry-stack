import assert from 'node:assert/strict'
import test from 'node:test'
import { StoreError, type StoreCollection } from '../functions/index.ts'
import { storeCollection, type HostStore, type WriteOutcome } from '../functions/store.ts'
import { fakeContext, memoryStore } from '../functions/testing.ts'
import { storeSuite } from './store-suite.ts'

storeSuite('memory store', async () => {
  let now = Date.now()
  return {
    host: memoryStore({ now: () => new Date(now) }),
    async advance(seconds) { now += seconds * 1000 },
  }
})

const storeError = (code: string) => (error: unknown) => error instanceof StoreError && error.code === code

function observed(host: HostStore) {
  const outcomes: WriteOutcome[] = []
  let started = 0
  const collection = storeCollection(host, 'leases', () => {
    started++
    return outcome => { outcomes.push(outcome) }
  })
  return { collection, outcomes, started: () => started }
}

test('store writes report written, and failed conditions report not-written', async () => {
  const { collection, outcomes, started } = observed(memoryStore())
  const version = await collection.put('lease', 'a', { ifAbsent: true })
  await collection.put('lease', 'b', { ifAbsent: true })
  await collection.delete('lease', { ifVersion: 'other' })
  await collection.delete('lease', { ifVersion: version! })
  await collection.delete('lease')
  assert.deepEqual(outcomes, ['written', 'not-written', 'not-written', 'written', 'not-written'])
  assert.equal(started(), 5)
})

test('store reads are not writes and a refused write is never sent', async () => {
  const sent: string[] = []
  const host = memoryStore()
  const watched: HostStore = {
    get: (...args) => { sent.push('get'); return host.get(...args) },
    put: (...args) => { sent.push('put'); return host.put(...args) },
    delete: (...args) => { sent.push('delete'); return host.delete(...args) },
    list: (...args) => { sent.push('list'); return host.list(...args) },
  }
  const { collection, outcomes, started } = observed(watched)
  await collection.get('lease')
  await collection.list()
  await assert.rejects(collection.put('', 1), storeError('store.invalid-key'))
  await assert.rejects(collection.put('key', 'x'.repeat(70_000)), storeError('store.too-large'))
  await assert.rejects(collection.put('key', 1, { ttl: 0 }), TypeError)
  await assert.rejects(collection.delete('a\u0000'), storeError('store.invalid-key'))
  assert.deepEqual(sent, ['get', 'list'])
  assert.deepEqual(outcomes, [])
  assert.equal(started(), 0)
})

test('a host failure is store.unavailable, and a sent write reports unknown', async () => {
  const cause = new Error('connection reset')
  const failing: HostStore = {
    get: async () => { throw cause },
    put: async () => { throw cause },
    delete: async () => { throw cause },
    list: async () => { throw cause },
  }
  const { collection, outcomes } = observed(failing)
  for (const call of [() => collection.get('k'), () => collection.list(), () => collection.put('k', 1), () => collection.delete('k')]) {
    await assert.rejects(call(), (error: unknown) => {
      assert.ok(error instanceof StoreError)
      assert.equal(error.code, 'store.unavailable')
      assert.equal(error.cause, cause)
      assert.doesNotMatch(error.message, /connection reset/u)
      return true
    })
  }
  assert.deepEqual(outcomes, ['unknown', 'unknown'])
})

test('the host contract carries JSON text and times in milliseconds', async () => {
  const calls: unknown[] = []
  const host: HostStore = {
    get: async (collection, key) => { calls.push(['get', collection, key]); return { value: '{"a":1}', version: '7', expiresAt: 1_000 } },
    put: async (collection, key, value, options) => { calls.push(['put', collection, key, value, options]); return '8' },
    delete: async (collection, key, options) => { calls.push(['delete', collection, key, options]); return true },
    list: async (collection, options) => {
      calls.push(['list', collection, options])
      return { entries: [{ key: 'k', value: '[1]', version: '9' }], next: 'k' }
    },
  }
  const collection = storeCollection(host, 'cursors')
  assert.deepEqual(await collection.get('k'), { value: { a: 1 }, version: '7', expiresAt: new Date(1_000) })
  assert.equal(await collection.put('k', { b: [true] }, { ttl: 5, ifAbsent: true }), '8')
  assert.equal(await collection.delete('k', { ifVersion: '8' }), true)
  assert.deepEqual(await collection.list({ prefix: 'k' }), { entries: [{ key: 'k', value: [1], version: '9' }], next: 'k' })
  assert.deepEqual(calls, [
    ['get', 'cursors', 'k'],
    ['put', 'cursors', 'k', '{"b":[true]}', { ifAbsent: true, ttlMs: 5_000 }],
    ['delete', 'cursors', 'k', { ifVersion: '8' }],
    ['list', 'cursors', { prefix: 'k', limit: 100 }],
  ])
})

test('a collection name follows the connection name rule', () => {
  for (const name of ['', 'Upper', '1st', 'has_underscore', 'x'.repeat(31), '_store', 'trailing-', 'a-', '-a']) {
    assert.throws(() => storeCollection(memoryStore(), name), TypeError)
  }
  for (const name of ['x'.repeat(30), 'a', 'a-b', 'a1', 'then', 'seen-events']) {
    assert.doesNotThrow(() => storeCollection(memoryStore(), name))
  }
})

test('memoryStore uses the given clock', async () => {
  let now = new Date('2026-12-16T00:00:00Z')
  const collection = storeCollection(memoryStore({ now: () => now }), 'leases')
  await collection.put('lease', 'a', { ttl: 10 })
  assert.deepEqual((await collection.get('lease'))!.expiresAt, new Date('2026-12-16T00:00:10Z'))
  now = new Date('2026-12-16T00:00:10Z')
  assert.equal(await collection.get('lease'), null)
})

test('fake contexts have a fresh memory store by default', async () => {
  const first = fakeContext('renew')
  const second = fakeContext('renew')
  await first.store.cursors!.put('position', 4)
  assert.deepEqual((await first.store.cursors!.get('position'))!.value, 4)
  assert.equal(await second.store.cursors!.get('position'), null)
})

test('two fake contexts share one memory store and its clock', async () => {
  let now = new Date('2026-12-16T00:00:00Z')
  const store = memoryStore({ now: () => now })
  const renew = fakeContext('renew', { store })
  const sweep = fakeContext('sweep', { store })
  await renew.store.leases!.put('job', 'renew', { ifAbsent: true, ttl: 60 })
  assert.equal(await sweep.store.leases!.put('job', 'sweep', { ifAbsent: true, ttl: 60 }), null)
  now = new Date('2026-12-16T00:01:00Z')
  assert.equal(typeof await sweep.store.leases!.put('job', 'sweep', { ifAbsent: true, ttl: 60 }), 'string')
})

test('fake contexts accept any collection name that follows the name rule', async () => {
  const ctx = fakeContext('renew')
  assert.equal(ctx.store['seen-events'], ctx.store['seen-events'])
  assert.throws(() => ctx.store.Bad, TypeError)
  assert.throws(() => ctx.store['trailing-'], TypeError)
  // `then` is a valid name. A collection is not callable, so awaiting the store still gives the store.
  const then = ctx.store.then!
  assert.equal(typeof then, 'object')
  await then.put('k', 1)
  assert.deepEqual((await ctx.store.then!.get('k'))!.value, 1)
  assert.equal(await ctx.store, ctx.store)
  assert.equal(Reflect.get(ctx.store, Symbol.iterator), undefined)
})

test('fake context overrides are typed', async () => {
  const store = memoryStore()
  fakeContext('renew', { store })
  // @ts-expect-error A store override is a memory store, not a record of collections.
  fakeContext('renew', { store: { cursors: {} } })
  const collection: StoreCollection = fakeContext('renew').store.cursors!
  // @ts-expect-error ttl is whole seconds.
  await assert.rejects(collection.put('k', 1, { ttl: '5' }), TypeError)
  // @ts-expect-error delete takes only ifVersion.
  await assert.rejects(collection.delete('k', { ttl: 5 }), TypeError)
})
