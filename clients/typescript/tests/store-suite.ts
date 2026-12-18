import assert from 'node:assert/strict'
import test from 'node:test'
import { StoreError, storeCollection, type HostStore } from '../functions/store.ts'

/** A host store under test. `advance` moves the store's clock forward, or waits for it to. */
export interface OpenedStore {
  readonly host: HostStore
  advance(seconds: number): Promise<void>
  close?(): Promise<void>
}

const storeError = (code: string) => (error: unknown) => error instanceof StoreError && error.code === code
const typeError = (error: unknown) => error instanceof TypeError && !(error instanceof StoreError)

/** The shared `ctx.store` suite. Every host store passes it through the common binding. */
export function storeSuite(label: string, open: () => Promise<OpenedStore>): void {
  let collections = 0
  const opened = async () => {
    const store = await open()
    const name = 'suite-' + String(++collections)
    return { ...store, name, collection: storeCollection(store.host, name) }
  }
  const run = (title: string, body: (store: Awaited<ReturnType<typeof opened>>) => Promise<void>) =>
    test(label + ': ' + title, async () => {
      const store = await opened()
      try { await body(store) } finally { await store.close?.() }
    })

  run('get gives null for a missing key, then the stored value and version', async ({ collection }) => {
    assert.equal(await collection.get('cursor'), null)
    const version = await collection.put('cursor', { page: 2, seen: ['a'] })
    assert.equal(typeof version, 'string')
    assert.deepEqual(await collection.get('cursor'), { value: { page: 2, seen: ['a'] }, version })
  })

  run('get and list give a fresh parsed value each time', async ({ collection }) => {
    await collection.put('item', { nested: { n: 1 } })
    const first = await collection.get('item')
    const second = await collection.get('item')
    assert.notEqual(first!.value, second!.value)
    assert.deepEqual(first!.value, second!.value)
    const listed = await collection.list()
    assert.notEqual(listed.entries[0]!.value, first!.value)
  })

  run('collections are separate within one store', async ({ host, name }) => {
    const other = storeCollection(host, name + '-other')
    const mine = storeCollection(host, name)
    await mine.put('shared-key', 'mine')
    assert.equal(await other.get('shared-key'), null)
    assert.equal(await other.delete('shared-key'), false)
    assert.deepEqual((await other.list()).entries, [])
  })

  run('put with ifAbsent writes once and gives null while an entry exists', async ({ collection }) => {
    const version = await collection.put('seen:event-1', true, { ifAbsent: true })
    assert.equal(typeof version, 'string')
    assert.equal(await collection.put('seen:event-1', false, { ifAbsent: true }), null)
    assert.deepEqual(await collection.get('seen:event-1'), { value: true, version })
  })

  run('two concurrent leases with ifAbsent and ttl: exactly one gets null', async ({ collection }) => {
    const results = await Promise.all([
      collection.put('lease', { holder: 'a' }, { ifAbsent: true, ttl: 30 }),
      collection.put('lease', { holder: 'b' }, { ifAbsent: true, ttl: 30 }),
    ])
    assert.equal(results.filter(result => result === null).length, 1)
    const held = await collection.get('lease')
    assert.equal(held!.version, results.find(result => result !== null))
  })

  run('put with ifVersion writes only over that version', async ({ collection }) => {
    const first = await collection.put('cursor', 1)
    const second = await collection.put('cursor', 2, { ifVersion: first! })
    assert.equal(typeof second, 'string')
    assert.notEqual(second, first)
    assert.equal(await collection.put('cursor', 3, { ifVersion: first! }), null)
    assert.equal(await collection.put('missing', 3, { ifVersion: first! }), null)
    assert.deepEqual(await collection.get('cursor'), { value: 2, version: second })
  })

  run('two updates over the same current version: exactly one writes, and its value and version stay', async ({ collection }) => {
    const current = await collection.put('cursor', { page: 1 })
    const results = await Promise.all([
      collection.put('cursor', { page: 2, by: 'a' }, { ifVersion: current! }),
      collection.put('cursor', { page: 2, by: 'b' }, { ifVersion: current! }),
    ])
    const won = results.filter(result => result !== null)
    assert.equal(won.length, 1)
    assert.notEqual(won[0], current)
    const by = results[0] === null ? 'b' : 'a'
    assert.deepEqual(await collection.get('cursor'), { value: { page: 2, by }, version: won[0] })
  })

  run('put replaces the entry whole: value, version and expiry', async ({ collection }) => {
    const leased = await collection.put('lease', 'a', { ttl: 60 })
    const entry = await collection.get('lease')
    assert.ok(entry!.expiresAt instanceof Date)
    const replaced = await collection.put('lease', 'b')
    assert.notEqual(replaced, leased)
    assert.deepEqual(await collection.get('lease'), { value: 'b', version: replaced })
    assert.equal(Object.hasOwn((await collection.get('lease'))!, 'expiresAt'), false)
  })

  run('a lease is renewed by put with ifVersion and ttl', async ({ collection, advance }) => {
    const first = await collection.put('lease', 'holder', { ifAbsent: true, ttl: 2 })
    await advance(1)
    const renewed = await collection.put('lease', 'holder', { ifVersion: first!, ttl: 2 })
    assert.equal(typeof renewed, 'string')
    await advance(1.5)
    assert.equal((await collection.get('lease'))!.version, renewed)
  })

  run('expiresAt is a Date about ttl seconds ahead', async ({ collection }) => {
    const before = Date.now()
    await collection.put('lease', 'a', { ttl: 100 })
    const { expiresAt } = (await collection.get('lease'))!
    assert.ok(expiresAt instanceof Date)
    assert.ok(Math.abs(expiresAt.getTime() - (before + 100_000)) < 5_000)
  })

  run('an expired entry is absent to get, list, delete and conditions', async ({ collection, advance }) => {
    const version = await collection.put('lease', 'a', { ttl: 1 })
    await collection.put('other', 'kept')
    await advance(1.5)
    assert.equal(await collection.get('lease'), null)
    assert.deepEqual((await collection.list()).entries.map(entry => entry.key), ['other'])
    assert.equal(await collection.delete('lease'), false)
    assert.equal(await collection.put('lease', 'b', { ifVersion: version! }), null)
    assert.equal(typeof await collection.put('lease', 'b', { ifAbsent: true }), 'string')
    assert.equal((await collection.get('lease'))!.value, 'b')
  })

  run('delete gives true once, and honours ifVersion', async ({ collection }) => {
    const version = await collection.put('lease', 'a')
    assert.equal(await collection.delete('lease', { ifVersion: 'not-' + version }), false)
    assert.equal(await collection.delete('lease', { ifVersion: version! }), true)
    assert.equal(await collection.delete('lease'), false)
    await collection.put('plain', 1)
    assert.equal(await collection.delete('plain'), true)
    assert.equal(await collection.get('plain'), null)
  })

  run('list entries carry key, value, version and expiresAt', async ({ collection }) => {
    const plain = await collection.put('a', { n: 1 })
    const leased = await collection.put('b', [2], { ttl: 60 })
    const { entries, next } = await collection.list()
    assert.equal(next, undefined)
    assert.deepEqual(entries[0], { key: 'a', value: { n: 1 }, version: plain })
    assert.equal(entries[1]!.key, 'b')
    assert.deepEqual(entries[1]!.value, [2])
    assert.equal(entries[1]!.version, leased)
    assert.ok(entries[1]!.expiresAt instanceof Date)
  })

  run('list orders keys by UTF-8 bytes', async ({ collection }) => {
    const keys = ['\u{1F600}', '�', 'b', 'a', 'B', 'é']
    for (const key of keys) await collection.put(key, key)
    assert.deepEqual((await collection.list()).entries.map(entry => entry.key), ['B', 'a', 'b', 'é', '�', '\u{1F600}'])
  })

  run('list pages give next only when another entry follows', async ({ collection }) => {
    for (const key of ['k1', 'k2', 'k3', 'k4']) await collection.put(key, key)
    const first = await collection.list({ limit: 2 })
    assert.deepEqual(first.entries.map(entry => entry.key), ['k1', 'k2'])
    assert.equal(first.next, 'k2')
    const second = await collection.list({ limit: 2, after: first.next })
    assert.deepEqual(second.entries.map(entry => entry.key), ['k3', 'k4'])
    assert.equal(second.next, undefined)
    assert.equal(Object.hasOwn(second, 'next'), false)
  })

  run('list limit defaults to 100 and accepts 1 to 1,000', async ({ collection }) => {
    for (let index = 0; index < 101; index++) await collection.put('k' + String(index).padStart(3, '0'), index)
    const page = await collection.list()
    assert.equal(page.entries.length, 100)
    assert.equal(page.next, 'k099')
    assert.equal((await collection.list({ limit: 1000 })).entries.length, 101)
    assert.equal((await collection.list({ limit: 1 })).entries.length, 1)
    for (const limit of [0, 1001, 1.5, Number.NaN, '10']) {
      await assert.rejects(collection.list({ limit } as never), typeError)
    }
  })

  run('list combines prefix and after, and prefix may be empty', async ({ collection }) => {
    for (const key of ['job:1', 'job:2', 'job:3', 'jobs', 'lease']) await collection.put(key, key)
    const page = await collection.list({ prefix: 'job:', after: 'job:1' })
    assert.deepEqual(page.entries.map(entry => entry.key), ['job:2', 'job:3'])
    assert.equal((await collection.list({ prefix: '' })).entries.length, 5)
    await assert.rejects(collection.list({ prefix: 'a\u0000' }), storeError('store.invalid-key'))
    await assert.rejects(collection.list({ after: '' }), storeError('store.invalid-key'))
  })

  run('a key is 1 to 512 bytes of well-formed UTF-8 with no control character', async ({ collection }) => {
    assert.equal(typeof await collection.put('x'.repeat(512), 1), 'string')
    assert.equal(typeof await collection.put('é'.repeat(256), 1), 'string')
    for (const key of ['', 'x'.repeat(513), 'é'.repeat(256) + 'x', 'a\u0000b', 'tab\t', 'del\u007f', 'c1\u0085', 'lone\uD800', 7]) {
      await assert.rejects(collection.put(key as string, 1), storeError('store.invalid-key'))
      await assert.rejects(collection.get(key as string), storeError('store.invalid-key'))
      await assert.rejects(collection.delete(key as string), storeError('store.invalid-key'))
    }
  })

  run('a value is at most 65,536 bytes of UTF-8 JSON text', async ({ collection }) => {
    assert.equal(typeof await collection.put('max', 'x'.repeat(65_534)), 'string')
    await assert.rejects(collection.put('over', 'x'.repeat(65_535)), storeError('store.too-large'))
    await assert.rejects(collection.put('wide', 'é'.repeat(32_768)), storeError('store.too-large'))
    assert.equal(await collection.get('over'), null)
  })

  run('a value nests at most 100 levels of arrays and objects', async ({ collection }) => {
    // levels counts the arrays and objects from the outermost to the innermost, itself included.
    const nested = (levels: number, wrap: (inner: unknown, level: number) => unknown, innermost: unknown) => {
      let value = innermost
      for (let level = 1; level < levels; level++) value = wrap(value, level)
      return value
    }
    const shapes = [
      { name: 'arrays', make: (levels: number) => nested(levels, inner => [inner], []) },
      { name: 'objects', make: (levels: number) => nested(levels, inner => ({ n: inner }), {}) },
      { name: 'mixed', make: (levels: number) => nested(levels, (inner, level) => level % 2 ? [1, inner] : { n: inner, s: 'x' }, { leaf: 'text' }) },
    ]
    for (const { name, make } of shapes) {
      const deepest = make(100)
      const version = await collection.put(name, deepest)
      assert.equal(typeof version, 'string', name)
      assert.deepEqual(await collection.get(name), { value: deepest, version }, name)
      await assert.rejects(collection.put(name + '-over', make(101)), storeError('store.invalid-value'), name)
      assert.equal(await collection.get(name + '-over'), null, name)
    }
    // Far beyond the rule, within the byte limit, and still the same caller input error.
    const deep = nested(30_000, inner => [inner], [])
    await assert.rejects(collection.put('deep', deep), storeError('store.invalid-value'))
    assert.equal(await collection.get('deep'), null)
  })

  run('a string the database cannot hold is store.invalid-value', async ({ collection }) => {
    const boxed = [new String('nul\u0000'), [new String('nul\u0000')], { nested: [new String('lone\uD800')] },
      { toJSON: () => new String('nul\u0000') }]
    for (const value of ['nul\u0000', { nested: ['lone\uDC00'] }, { ['name\u0000']: 1 }, { ['\uD800']: 1 }, ...boxed]) {
      await assert.rejects(collection.put('bad', value), storeError('store.invalid-value'))
    }
    assert.equal(await collection.get('bad'), null)
    let calls = 0
    assert.equal(typeof await collection.put('once', { at: { toJSON: () => { calls++; return new String('t') } } }), 'string')
    assert.equal(calls, 1)
    assert.deepEqual((await collection.get('once'))!.value, { at: 't' })
    assert.equal(typeof await collection.put('escaped', '\\u0000 is text'), 'string')
    assert.equal((await collection.get('escaped'))!.value, '\\u0000 is text')
  })

  run('programming errors are a TypeError', async ({ collection }) => {
    const cyclic: Record<string, unknown> = {}
    cyclic.self = cyclic
    const throwing = { get member() { throw new RangeError('getter') } }
    const failingToJSON = { toJSON() { throw new StoreError('store.invalid-key', 'not a key') } }
    for (const value of [undefined, () => 1, Symbol('s'), 1n, cyclic, throwing, [throwing], failingToJSON]) {
      await assert.rejects(collection.put('key', value), typeError)
    }
    assert.equal(await collection.get('key'), null)
    for (const ttl of [0, 31_622_401, 1.5, -1, '5']) {
      await assert.rejects(collection.put('key', 1, { ttl } as never), typeError)
    }
    assert.equal(typeof await collection.put('key', 1, { ttl: 31_622_400 }), 'string')
    await assert.rejects(collection.put('key', 1, { ifAbsent: true, ifVersion: '1' }), typeError)
    await assert.rejects(collection.put('key', 1, { ifAbsent: false, ifVersion: '1' }), typeError)
    await assert.rejects(collection.put('key', 1, [] as never), typeError)
    await assert.rejects(collection.put('key', 1, { [Symbol('ttl')]: 5 } as never), typeError)
    await assert.rejects(collection.delete('key', [] as never), typeError)
    await assert.rejects(collection.delete('key', { [Symbol('ifVersion')]: '1' } as never), typeError)
    await assert.rejects(collection.list([] as never), typeError)
    await assert.rejects(collection.list({ [Symbol('limit')]: 1 } as never), typeError)
    await assert.rejects(collection.put('key', 1, { ifVersion: 1 } as never), typeError)
    await assert.rejects(collection.put('key', 1, { ifAbsent: 'yes' } as never), typeError)
    await assert.rejects(collection.put('key', 1, { expires: 5 } as never), typeError)
    await assert.rejects(collection.delete('key', { ifVersion: 1 } as never), typeError)
    await assert.rejects(collection.delete('key', { ttl: 5 } as never), typeError)
    await assert.rejects(collection.list({ from: 'a' } as never), typeError)
  })
}
