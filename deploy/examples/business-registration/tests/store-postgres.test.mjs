import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, connect as connectTcp } from 'node:net'
import { after, test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import pg from 'pg'
import { storeCollection } from '../../../../clients/typescript/functions/store.ts'
import { storeSuite } from '../../../../clients/typescript/tests/store-suite.ts'
import {
  STORE_CLEANUP_BATCH, initialiseStore, postgresStore, removeExpiredEntries, storePoolOptions, storeWaitMs,
} from '../store.mjs'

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

test('the store waits no longer than the shortest deadline of a function that uses it', () => {
  const item = (timeoutSeconds, store) => ({ limits: { timeoutSeconds }, store })
  assert.equal(storeWaitMs([item(5, ['leases']), item(2, []), item(30, ['leases', 'cursors'])]), 5000)
  assert.equal(storeWaitMs([item(1, ['leases'])]), 1000)
  // A store no function lists still removes expired entries, under the connect bound the host
  // uses for every database.
  assert.equal(storeWaitMs([item(5, [])]), 30_000)
  assert.deepEqual(storePoolOptions(5000), {
    connectionTimeoutMillis: 5000, query_timeout: 5000, statement_timeout: 5000,
  })
  // A connection opens within the host's 30 s connect bound however long the deadline.
  assert.deepEqual(storePoolOptions(300_000), {
    connectionTimeoutMillis: 30_000, query_timeout: 300_000, statement_timeout: 300_000,
  })
})

// Without the store's bounds these calls never end, so each live case below has a timeout.
// A TCP relay to the test database that can stop forwarding, as a network path or a database
// that stops answering does: accepted connections and new ones then get no bytes either way.
async function stallingRelay() {
  const target = new URL(url)
  const sockets = new Set()
  let stalled = false
  const server = createServer(client => {
    const upstream = connectTcp(Number(target.port || 5432), target.hostname)
    const pair = { client, upstream }
    sockets.add(pair)
    const forward = (from, to) => from.on('data', chunk => { if (!stalled) to.write(chunk) })
    forward(client, upstream)
    forward(upstream, client)
    const close = () => {
      sockets.delete(pair)
      client.destroy()
      upstream.destroy()
    }
    client.on('close', close).on('error', close)
    upstream.on('close', close).on('error', close)
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    port: server.address().port,
    open: () => sockets.size,
    stall: () => { stalled = true },
    recover: () => { stalled = false },
    close: () => {
      for (const { client, upstream } of sockets) { client.destroy(); upstream.destroy() }
      return new Promise(resolve => server.close(resolve))
    },
  }
}

// The host's store pool, with the test database's credentials, through the relay.
function hostPool(port, waitMs) {
  const target = new URL(url)
  const relayed = new pg.Pool({
    host: '127.0.0.1',
    port,
    database: target.pathname.slice(1),
    user: decodeURIComponent(target.username),
    password: decodeURIComponent(target.password),
    max: 2,
    ...storePoolOptions(waitMs),
  })
  relayed.on('error', () => {})
  return relayed
}

const elapsed = async work => {
  const started = performance.now()
  const outcome = await work().then(value => ({ value }), error => ({ error }))
  return { ...outcome, ms: performance.now() - started }
}

test('a delayed query ends within the store deadline and its connection is not reused', { skip, timeout: 20_000 }, async t => {
  await initialiseStore(pool)
  const waitMs = 500
  const relay = await stallingRelay()
  const relayed = hostPool(relay.port, waitMs)
  t.after(async () => { await relayed.end(); await relay.close() })
  const collection = storeCollection(postgresStore(relayed), 'delay-' + randomBytes(8).toString('hex'))
  await collection.put('kept', 1)
  const backend = async () => (await relayed.query('SELECT pg_backend_pid() AS pid')).rows[0].pid
  const first = await backend()
  assert.equal(relayed.totalCount, 1)

  const slow = await elapsed(() => relayed.query('SELECT pg_sleep(5)'))
  assert.ok(slow.error, 'The delayed query must fail.')
  assert.ok(slow.ms < waitMs + 400, `The delayed query took ${Math.round(slow.ms)} ms.`)
  assert.equal(relayed.totalCount, 0, 'The connection whose query timed out must leave the pool.')

  // Later calls get a connection, a new one, and answer. The call opens that connection first,
  // and on a loaded runner TCP, startup and authentication alone can take most of waitMs. It is
  // bounded by one wait for the connection and one for the query, still far below the delayed
  // query's five seconds, so it shows the call did not reuse that connection's wait.
  const answered = await elapsed(() => collection.get('kept'))
  assert.equal(answered.value?.value, 1)
  assert.ok(answered.ms < 2 * waitMs + 400, `The next call took ${Math.round(answered.ms)} ms.`)
  assert.notEqual(await backend(), first, 'A new connection must serve the next call.')
  const gone = Date.now() + 2000
  const alive = async () => (await pool.query('SELECT 1 FROM pg_stat_activity WHERE pid = $1', [first])).rowCount
  while (await alive() > 0 && Date.now() < gone) await sleep(20)
  assert.equal(await alive(), 0, 'The connection whose query timed out must be closed.')
})

test('a connection that stops answering is destroyed, later calls wait within the deadline, and calls resume after recovery', { skip, timeout: 20_000 }, async t => {
  await initialiseStore(pool)
  const waitMs = 500
  const relay = await stallingRelay()
  const relayed = hostPool(relay.port, waitMs)
  t.after(async () => { await relayed.end(); await relay.close() })
  const collection = storeCollection(postgresStore(relayed), 'stall-' + randomBytes(8).toString('hex'))
  await Promise.all([collection.put('a', 1), collection.put('b', 2)])
  assert.equal(relayed.totalCount, 2)

  relay.stall()
  // Both pooled connections stop answering mid-query, and a third call waits for a slot.
  const calls = await Promise.all([
    elapsed(() => collection.get('a')),
    elapsed(() => collection.get('b')),
    elapsed(() => collection.get('a')),
  ])
  for (const call of calls) {
    assert.ok(call.error, 'A call through a stalled database must fail.')
    assert.ok(call.ms < 2 * waitMs + 400, `A stalled call took ${Math.round(call.ms)} ms.`)
  }
  // No connection that stopped answering stays in the pool, and the relay sees each one closed.
  assert.equal(relayed.idleCount, 0)
  const drained = Date.now() + 2000
  while (relay.open() > 0 && Date.now() < drained) await sleep(20)
  assert.equal(relay.open(), 0, 'The host must destroy each connection whose query timed out.')

  relay.recover()
  // The first call after recovery opens a new connection before its query, and on a loaded
  // runner that can take most of waitMs. Each phase has its own wait, so it is bounded by two.
  // A call still held by the stall would not answer at all.
  const resumed = await elapsed(() => collection.get('b'))
  assert.equal(resumed.value?.value, 2)
  assert.ok(resumed.ms < 2 * waitMs + 400, `The first call after recovery took ${Math.round(resumed.ms)} ms.`)
})
