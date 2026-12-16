import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { after, test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import pg from 'pg'
import { storeCollection } from '../../../../clients/typescript/functions/store.ts'
import { storeSuite } from '../../../../clients/typescript/tests/store-suite.ts'
import { STORE_CLEANUP_BATCH, initialiseStore, postgresStore, removeExpiredEntries } from '../store.mjs'

// The PostgreSQL store against a disposable database: the shared `ctx.store` suite through the
// common binding, plus the races and the cleanup batch only a real database shows. Start it on an
// empty database: the shared suite names its collections suite-1, suite-2 and so on. Nothing here
// drops or deletes data outside the collections it writes.
const url = process.env.REGISTRY_STORE_TEST_DATABASE_URL
const skip = url ? false : 'REGISTRY_STORE_TEST_DATABASE_URL names no disposable database'

const pool = url ? new pg.Pool({ connectionString: url, max: 24 }) : null
after(() => pool?.end())

test('hosts that start together all create the layout once', { skip }, async () => {
  const starts = await Promise.allSettled(Array.from({ length: 16 }, () => initialiseStore(pool)))
  assert.deepEqual(starts.filter(start => start.status === 'rejected').map(start => start.reason), [])
  const { rows } = await pool.query(
    "SELECT relname, relkind FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relname LIKE 'registry_store%' ORDER BY relname")
  assert.deepEqual(rows, [
    { relname: 'registry_store', relkind: 'r' },
    { relname: 'registry_store_expires_at', relkind: 'i' },
    { relname: 'registry_store_pkey', relkind: 'i' },
    { relname: 'registry_store_version', relkind: 'S' },
  ])
  await initialiseStore(pool)
})

if (pool) {
  storeSuite('postgres store', async () => {
    await initialiseStore(pool)
    return { host: postgresStore(pool), advance: seconds => sleep(seconds * 1000) }
  })
} else {
  test('postgres store: shared suite', { skip }, () => {})
}

// A provided database keeps the server's default collation, often not C. There only the key
// column's own "C" collation orders keys by UTF-8 bytes, for each listing and for its cursor.
// Point REGISTRY_STORE_TEST_DATABASE_URL at a provided database to prove it where it matters.
test('keys list and page in UTF-8 byte order where the database collation would not', { skip }, async () => {
  await initialiseStore(pool)
  const keys = ['\u{1F600}', 'b', 'a b', 'a', 'B', 'é', 'Z']
  const bytes = keys.toSorted((left, right) => Buffer.compare(Buffer.from(left), Buffer.from(right)))
  const { rows: [{ order }] } = await pool.query('SELECT array_agg(k ORDER BY k) AS order FROM unnest($1::text[]) AS k', [keys])
  assert.notDeepEqual(order, bytes, 'This database orders the keys by bytes already, so it proves nothing.')
  const collection = storeCollection(postgresStore(pool), 'bytes-' + randomBytes(8).toString('hex'))
  for (const key of keys) await collection.put(key, key)
  assert.deepEqual((await collection.list()).entries.map(entry => entry.key), bytes)
  const paged = []
  let after
  do {
    const page = await collection.list(after === undefined ? { limit: 2 } : { limit: 2, after })
    paged.push(...page.entries.map(entry => entry.key))
    after = page.next
  } while (after !== undefined)
  assert.deepEqual(paged, bytes)
  const { rows: [{ collation }] } = await pool.query([
    'SELECT c.collname AS collation FROM pg_attribute a JOIN pg_collation c ON c.oid = a.attcollation',
    "WHERE a.attrelid = 'public.registry_store'::regclass AND a.attname = 'key'",
  ].join('\n'))
  assert.equal(collation, 'C')
})

test('many concurrent ifAbsent puts over a missing and over an expired entry: exactly one writes', { skip }, async () => {
  await initialiseStore(pool)
  const collection = storeCollection(postgresStore(pool), 'race-' + randomBytes(8).toString('hex'))
  const race = () => Promise.all(Array.from({ length: 20 }, (_, holder) =>
    collection.put('lease', { holder }, { ifAbsent: true, ttl: 1 })))
  for (const round of ['missing', 'expired']) {
    const results = await race()
    const won = results.filter(result => result !== null)
    assert.equal(won.length, 1, round)
    assert.equal((await collection.get('lease')).version, won[0], round)
    await sleep(1500)
  }
})

test('cleanup removes expired entries in batches of 1,000 and keeps live ones', { skip }, async () => {
  await initialiseStore(pool)
  const name = 'cleanup-' + randomBytes(8).toString('hex')
  await pool.query([
    'INSERT INTO public.registry_store (collection, key, value, version, expires_at)',
    "SELECT $1, 'expired-' || n, 'true', nextval('public.registry_store_version'), now() - interval '1 second'",
    'FROM generate_series(1, $2::integer) AS n',
  ].join('\n'), [name, STORE_CLEANUP_BATCH + 1])
  const collection = storeCollection(postgresStore(pool), name)
  await collection.put('leased', 1, { ttl: 600 })
  await collection.put('lasting', 2)
  // Other tests may leave expired entries too, so only the first batch has a known size.
  assert.equal(await removeExpiredEntries(pool), STORE_CLEANUP_BATCH)
  let passes = 1
  while (await removeExpiredEntries(pool) > 0) passes++
  assert.ok(passes >= 2)
  const { rows } = await pool.query('SELECT key FROM public.registry_store WHERE collection = $1 ORDER BY key', [name])
  assert.deepEqual(rows.map(row => row.key), ['lasting', 'leased'])
})
