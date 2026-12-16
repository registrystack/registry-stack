import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import {
  STORE_CLEANUP_BATCH,
  STORE_LOCK_KEY,
  initialiseStore,
  postgresStore,
  removeExpiredEntries,
} from '../store.mjs'

// A fake pg pool: records every statement and answers from a script of results or errors.
class FakePool {
  constructor(answers = []) {
    this.answers = [...answers]
    this.queries = []
    this.clients = []
  }

  answer(text, values) {
    this.queries.push({ text, values })
    const next = this.answers.length > 0 ? this.answers.shift() : { rows: [], rowCount: 0 }
    return next instanceof Error ? Promise.reject(next) : Promise.resolve(next)
  }

  query(text, values) {
    return this.answer(text, values)
  }

  async connect() {
    const client = {
      released: [],
      query: (text, values) => this.answer(text, values),
      release: error => client.released.push(error ?? null),
    }
    this.clients.push(client)
    return client
  }
}

const statements = pool => pool.queries.map(({ text }) => text)

test('the lock key is the domain-separated digest of the store layout name', () => {
  const digest = createHash('sha256').update('registry-functions:store').digest()
  assert.deepEqual(STORE_LOCK_KEY, [digest.readInt32BE(0), digest.readInt32BE(4)])
})

test('initialiseStore creates the layout in one transaction under a transaction-scoped lock', async () => {
  const pool = new FakePool()
  await initialiseStore(pool)
  assert.equal(pool.clients.length, 1)
  assert.deepEqual(pool.clients[0].released, [null])
  const sql = statements(pool)
  assert.equal(sql[0], 'BEGIN')
  assert.match(sql[1], /pg_advisory_xact_lock\(\$1::integer, \$2::integer\)/u)
  assert.deepEqual(pool.queries[1].values, [...STORE_LOCK_KEY])
  assert.match(sql[2], /^CREATE SEQUENCE IF NOT EXISTS public\.registry_store_version\b/u)
  assert.match(sql[3], /^CREATE TABLE IF NOT EXISTS public\.registry_store \(/u)
  for (const column of [
    /collection text NOT NULL/u,
    /key text COLLATE "C" NOT NULL/u,
    /value jsonb NOT NULL/u,
    /version bigint NOT NULL/u,
    /expires_at timestamptz[,\n]/u,
    /PRIMARY KEY \(collection, key\)/u,
  ]) assert.match(sql[3], column)
  assert.match(sql[4], /^CREATE INDEX IF NOT EXISTS \S+ ON public\.registry_store \(expires_at\)$/u)
  assert.equal(sql[5], 'COMMIT')
  assert.equal(sql.length, 6)
})

test('initialiseStore rethrows a failed statement and discards the connection without committing', async () => {
  const refused = new Error('permission denied for schema public')
  const pool = new FakePool([{ rows: [] }, { rows: [] }, { rows: [] }, refused])
  await assert.rejects(initialiseStore(pool), error => error === refused)
  assert.deepEqual(pool.clients[0].released, [refused])
  assert.ok(!statements(pool).includes('COMMIT'))
})

test('initialiseStore rethrows when the database cannot be reached', async () => {
  const unreachable = new Error('connect ECONNREFUSED')
  const pool = new FakePool()
  pool.connect = () => Promise.reject(unreachable)
  await assert.rejects(initialiseStore(pool), error => error === unreachable)
})

test('every operation reads only live entries by the database clock', async () => {
  const pool = new FakePool()
  const store = postgresStore(pool)
  await store.get('c', 'k')
  await store.put('c', 'k', '1', { ifVersion: '1' })
  await store.delete('c', 'k', {})
  await store.list('c', { limit: 1 })
  for (const text of statements(pool)) assert.match(text, /expires_at > now\(\)/u)
})

test('get gives null for no row', async () => {
  const pool = new FakePool([{ rows: [], rowCount: 0 }])
  assert.equal(await postgresStore(pool).get('cursors', 'feed'), null)
  assert.deepEqual(pool.queries[0].values, ['cursors', 'feed'])
  assert.match(pool.queries[0].text, /WHERE collection = \$1 AND key = \$2/u)
})

test('get gives the JSON text, the version and the expiry in milliseconds', async () => {
  const pool = new FakePool([
    { rows: [{ value: '{"page":2}', version: '7', expires_at: 1_800_000_000_123 }], rowCount: 1 },
    { rows: [{ value: 'true', version: '8', expires_at: null }], rowCount: 1 },
  ])
  const store = postgresStore(pool)
  assert.deepEqual(await store.get('c', 'a'), { value: '{"page":2}', version: '7', expiresAt: 1_800_000_000_123 })
  const lasting = await store.get('c', 'b')
  assert.deepEqual(lasting, { value: 'true', version: '8' })
  assert.ok(!Object.hasOwn(lasting, 'expiresAt'))
  assert.match(pool.queries[0].text, /value::text AS value, version::text AS version/u)
})

test('put without a condition replaces the entry whole and gives the new version', async () => {
  const pool = new FakePool([{ rows: [{ version: '3' }], rowCount: 1 }])
  assert.equal(await postgresStore(pool).put('c', 'k', '{"a":1}', {}), '3')
  const [{ text, values }] = pool.queries
  assert.deepEqual(values, ['c', 'k', '{"a":1}', null])
  assert.match(text, /^INSERT INTO public\.registry_store/u)
  assert.match(text, /nextval\('public\.registry_store_version'\)/u)
  assert.match(text, /ON CONFLICT \(collection, key\) DO UPDATE SET value = EXCLUDED\.value, version = EXCLUDED\.version, expires_at = EXCLUDED\.expires_at\n/u)
  assert.doesNotMatch(text, /WHERE/u)
})

test('put passes ttl in milliseconds for the database clock', async () => {
  const pool = new FakePool([{ rows: [{ version: '4' }], rowCount: 1 }])
  await postgresStore(pool).put('c', 'k', '1', { ttlMs: 30_000 })
  assert.deepEqual(pool.queries[0].values, ['c', 'k', '1', 30_000])
  assert.match(pool.queries[0].text, /now\(\) \+ \$4::bigint \* interval '1 millisecond'/u)
})

test('put with ifAbsent writes over no entry or an expired one, and gives null over a live one', async () => {
  const pool = new FakePool([{ rows: [{ version: '5' }], rowCount: 1 }, { rows: [], rowCount: 0 }])
  const store = postgresStore(pool)
  assert.equal(await store.put('c', 'lease', '{}', { ifAbsent: true, ttlMs: 1000 }), '5')
  assert.equal(await store.put('c', 'lease', '{}', { ifAbsent: true }), null)
  const [{ text, values }] = pool.queries
  assert.deepEqual(values, ['c', 'lease', '{}', 1000])
  assert.match(text, /^INSERT INTO public\.registry_store/u)
  assert.match(text, /DO UPDATE SET .*\n\s*WHERE registry_store\.expires_at <= now\(\)\n/u)
})

test('put with ifVersion updates only that live version and compares it as text', async () => {
  const pool = new FakePool([{ rows: [{ version: '9' }], rowCount: 1 }, { rows: [], rowCount: 0 }])
  const store = postgresStore(pool)
  assert.equal(await store.put('c', 'k', '2', { ifVersion: '8', ttlMs: 5000 }), '9')
  assert.equal(await store.put('c', 'k', '2', { ifVersion: 'not-a-number' }), null)
  assert.deepEqual(pool.queries[0].values, ['c', 'k', '2', 5000, '8'])
  assert.deepEqual(pool.queries[1].values, ['c', 'k', '2', null, 'not-a-number'])
  assert.match(pool.queries[0].text, /^UPDATE public\.registry_store SET value = \$3::jsonb, version = nextval/u)
  assert.match(pool.queries[0].text, /version::text = \$5/u)
})

test('delete gives true only when a row was removed, and passes ifVersion or null', async () => {
  const pool = new FakePool([{ rows: [], rowCount: 1 }, { rows: [], rowCount: 0 }])
  const store = postgresStore(pool)
  assert.equal(await store.delete('c', 'lease', { ifVersion: '5' }), true)
  assert.equal(await store.delete('c', 'lease', {}), false)
  assert.deepEqual(pool.queries[0].values, ['c', 'lease', '5'])
  assert.deepEqual(pool.queries[1].values, ['c', 'lease', null])
  assert.match(pool.queries[0].text, /^DELETE FROM public\.registry_store WHERE collection = \$1 AND key = \$2/u)
  assert.match(pool.queries[0].text, /\(\$3::text IS NULL OR version::text = \$3\)/u)
})

const row = (key, expires = null) => ({ key, value: '"' + key + '"', version: '1', expires_at: expires })

test('list reads one row more than limit and gives next as the last key of a full page', async () => {
  const pool = new FakePool([{ rows: [row('a'), row('b', 42), row('c')], rowCount: 3 }])
  const page = await postgresStore(pool).list('c', { prefix: 'p', after: 'm', limit: 2 })
  assert.deepEqual(page, {
    entries: [
      { key: 'a', value: '"a"', version: '1' },
      { key: 'b', value: '"b"', version: '1', expiresAt: 42 },
    ],
    next: 'b',
  })
  assert.deepEqual(pool.queries[0].values, ['c', 'p', 'm', 3])
  assert.match(pool.queries[0].text, /starts_with\(key, \$2\)/u)
  assert.match(pool.queries[0].text, /\(\$3::text IS NULL OR key > \$3\)/u)
  assert.match(pool.queries[0].text, /ORDER BY key\nLIMIT \$4$/u)
})

test('list without prefix or after gives no next when no entry follows', async () => {
  const pool = new FakePool([{ rows: [row('a')], rowCount: 1 }])
  const page = await postgresStore(pool).list('c', { limit: 2 })
  assert.deepEqual(page, { entries: [{ key: 'a', value: '"a"', version: '1' }] })
  assert.ok(!Object.hasOwn(page, 'next'))
  assert.deepEqual(pool.queries[0].values, ['c', '', null, 3])
})

test('removeExpiredEntries removes one batch of expired rows and gives the count', async () => {
  const pool = new FakePool([{ rows: [], rowCount: 17 }])
  assert.equal(STORE_CLEANUP_BATCH, 1000)
  assert.equal(await removeExpiredEntries(pool), 17)
  const [{ text, values }] = pool.queries
  assert.equal(pool.queries.length, 1)
  assert.deepEqual(values, [1000])
  assert.match(text, /^DELETE FROM public\.registry_store WHERE \(collection, key\) IN \(/u)
  assert.match(text, /WHERE expires_at <= now\(\) LIMIT \$1\)/u)
  // Rechecked on the row as it stands, so a lease renewed meanwhile is not removed.
  assert.match(text, /\)\nAND expires_at <= now\(\)$/u)
})

test('a driver error from any operation reaches the caller unchanged', async () => {
  const lost = new Error('Connection terminated unexpectedly')
  const pool = new FakePool([lost, lost, lost, lost, lost])
  const store = postgresStore(pool)
  for (const attempt of [
    () => store.get('c', 'k'),
    () => store.put('c', 'k', '1', {}),
    () => store.delete('c', 'k', {}),
    () => store.list('c', { limit: 1 }),
    () => removeExpiredEntries(pool),
  ]) await assert.rejects(attempt(), error => error === lost)
})
