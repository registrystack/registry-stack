import { createHash } from 'node:crypto'

// The PostgreSQL side of `ctx.store` for the reference host: storage only. The common binding in
// @registrystack/client owns every rule (keys, values, sizes, options), so nothing here validates.
// Each operation is one statement. An expired entry is absent to every operation by the database
// clock and stays in the table until removeExpiredEntries takes it. Callers pass a pg Pool; the
// host owns its lifecycle, the start-up call to initialiseStore and the cleanup schedule.

// Domain-separated 64-bit advisory lock key (two signed 32-bit integers) derived from
// 'registry-functions:store'. PostgreSQL scopes advisory locks to the current database.
const lockKeyDigest = createHash('sha256').update('registry-functions:store').digest()
export const STORE_LOCK_KEY = Object.freeze([
  lockKeyDigest.readInt32BE(0),
  lockKeyDigest.readInt32BE(4),
])

export const STORE_CLEANUP_BATCH = 1000

// The host's connect bound: the longest any store connection takes to open, and the bound on the
// layout and the first removal of expired entries at startup. A store with no function listing it
// waits this long for everything.
export const STORE_STARTUP_WAIT_MS = 30_000

// The longest each store wait lasts, in milliseconds: the shortest deadline of a function that
// lists a store collection. An operation is bounded per phase, a pool slot or a new connection and
// then its query, each from its own start, so one operation can take up to two deadlines.
export function storeWaitMs(functions) {
  const deadlines = functions.filter(item => item.store.length > 0).map(item => item.limits.timeoutSeconds * 1000)
  return deadlines.length > 0 ? Math.min(...deadlines) : STORE_STARTUP_WAIT_MS
}

// The pg Pool options that bound every store wait: a pool slot or a new connection
// (connectionTimeoutMillis, never past the host's connect bound), and each query, on the client (query_timeout) for a connection that
// stops answering and on the server (statement_timeout) for a statement that runs long. A query
// that fails releases its connection with the error, so the pool discards it and opens a new one
// for a later call.
export function storePoolOptions(waitMs) {
  return { connectionTimeoutMillis: Math.min(waitMs, STORE_STARTUP_WAIT_MS), query_timeout: waitMs, statement_timeout: waitMs }
}

// One layout and no ledger: a later change adds its own idempotent statement here.
const LAYOUT_SQL = Object.freeze([
  'CREATE SEQUENCE IF NOT EXISTS public.registry_store_version',
  [
    'CREATE TABLE IF NOT EXISTS public.registry_store (',
    '  collection text NOT NULL,',
    '  key text COLLATE "C" NOT NULL,',
    '  value jsonb NOT NULL,',
    '  version bigint NOT NULL,',
    '  expires_at timestamptz,',
    '  PRIMARY KEY (collection, key)',
    ')',
  ].join('\n'),
  'CREATE INDEX IF NOT EXISTS registry_store_expires_at ON public.registry_store (expires_at)',
])
const LAYOUT_LOCK_SQL = 'SELECT pg_advisory_xact_lock($1::integer, $2::integer)'

const LIVE = '(expires_at IS NULL OR expires_at > now())'
const ENTRY_COLUMNS =
  'value::text AS value, version::text AS version, floor(extract(epoch FROM expires_at) * 1000)::float8 AS expires_at'
const EXPIRES_AT = "now() + $4::bigint * interval '1 millisecond'"

const GET_SQL = [
  `SELECT ${ENTRY_COLUMNS} FROM public.registry_store`,
  `WHERE collection = $1 AND key = $2 AND ${LIVE}`,
].join('\n')
const INSERT_SQL = [
  'INSERT INTO public.registry_store (collection, key, value, version, expires_at)',
  `VALUES ($1, $2, $3::jsonb, nextval('public.registry_store_version'), ${EXPIRES_AT})`,
  'ON CONFLICT (collection, key) DO UPDATE SET value = EXCLUDED.value, version = EXCLUDED.version, expires_at = EXCLUDED.expires_at',
].join('\n')
const PUT_SQL = `${INSERT_SQL}\nRETURNING version::text AS version`
// A concurrent insert of the same key waits on the first and then finds a live entry.
const PUT_IF_ABSENT_SQL = [
  INSERT_SQL,
  '  WHERE registry_store.expires_at <= now()',
  'RETURNING version::text AS version',
].join('\n')
// Versions are opaque strings to the caller, so one that is not a number is a failed condition.
const PUT_IF_VERSION_SQL = [
  `UPDATE public.registry_store SET value = $3::jsonb, version = nextval('public.registry_store_version'), expires_at = ${EXPIRES_AT}`,
  `WHERE collection = $1 AND key = $2 AND version::text = $5 AND ${LIVE}`,
  'RETURNING version::text AS version',
].join('\n')
const DELETE_SQL = [
  'DELETE FROM public.registry_store WHERE collection = $1 AND key = $2',
  `AND ($3::text IS NULL OR version::text = $3) AND ${LIVE}`,
].join('\n')
// The key column's "C" collation orders by bytes, as the memory store does.
const LIST_SQL = [
  `SELECT key, ${ENTRY_COLUMNS} FROM public.registry_store`,
  `WHERE collection = $1 AND starts_with(key, $2) AND ($3::text IS NULL OR key > $3) AND ${LIVE}`,
  'ORDER BY key',
  'LIMIT $4',
].join('\n')
// The outer condition is rechecked on the row as it stands, so a lease renewed meanwhile stays.
const REMOVE_EXPIRED_SQL = [
  'DELETE FROM public.registry_store WHERE (collection, key) IN (',
  '  SELECT collection, key FROM public.registry_store WHERE expires_at <= now() LIMIT $1)',
  'AND expires_at <= now()',
].join('\n')

// Creates the layout in one transaction under a transaction-scoped advisory lock, so hosts that
// start together do not race. A failure is rethrown and the connection is discarded, which ends
// the open transaction.
export async function initialiseStore(pool) {
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    await client.query(LAYOUT_LOCK_SQL, [...STORE_LOCK_KEY])
    for (const statement of LAYOUT_SQL) await client.query(statement)
    await client.query('COMMIT')
  } catch (error) {
    client.release(error)
    throw error
  }
  client.release()
}

// Removes at most one batch of expired entries and gives how many were removed.
export async function removeExpiredEntries(pool) {
  const result = await pool.query(REMOVE_EXPIRED_SQL, [STORE_CLEANUP_BATCH])
  return result.rowCount
}

function entry(row) {
  return {
    value: row.value,
    version: row.version,
    ...(row.expires_at === null ? {} : { expiresAt: row.expires_at }),
  }
}

// The host side of `ctx.store` (HostStore in @registrystack/client functions/store.ts).
export function postgresStore(pool) {
  return Object.freeze({
    async get(collection, key) {
      const { rows } = await pool.query(GET_SQL, [collection, key])
      return rows.length === 0 ? null : entry(rows[0])
    },
    async put(collection, key, value, { ifAbsent, ifVersion, ttlMs }) {
      const values = [collection, key, value, ttlMs ?? null]
      const { rows } = ifAbsent === true
        ? await pool.query(PUT_IF_ABSENT_SQL, values)
        : ifVersion !== undefined
          ? await pool.query(PUT_IF_VERSION_SQL, [...values, ifVersion])
          : await pool.query(PUT_SQL, values)
      return rows.length === 0 ? null : rows[0].version
    },
    async delete(collection, key, { ifVersion }) {
      const result = await pool.query(DELETE_SQL, [collection, key, ifVersion ?? null])
      return result.rowCount > 0
    },
    async list(collection, { prefix, after, limit }) {
      const { rows } = await pool.query(LIST_SQL, [collection, prefix ?? '', after ?? null, limit + 1])
      const entries = rows.slice(0, limit).map(row => ({ key: row.key, ...entry(row) }))
      return { entries, ...(rows.length > limit ? { next: entries.at(-1).key } : {}) }
    },
  })
}
