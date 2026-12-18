import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import pg from 'pg'
import {
  DEFAULT_LOCK_TIMEOUT_MS,
  MIGRATION_ERROR_CODES,
  MIGRATION_LOCK_KEY,
  ManifestConnectionsError,
  MigrationError,
  applyMigrations,
  parseManifestConnections,
  runConnectionMigrations,
  transactionControlStatement,
} from '../migrations.mjs'

const sharedConnectionMigrations = JSON.parse(
  await readFile(new URL('./connection-migrations.json', import.meta.url), 'utf8'),
)

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

async function localFixtures(t, entries) {
  const dir = await mkdtemp(join(tmpdir(), 'reference-migrations-test-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const migrations = []
  for (const [name, content] of entries) {
    const raw = typeof content === 'string' ? Buffer.from(content, 'utf8') : Buffer.from(content)
    const filePath = join(dir, name)
    await writeFile(filePath, raw)
    migrations.push({ name, bytes: await readFile(filePath) })
  }
  return migrations
}

async function appliedDatabase(t, entries, options = { connection: 'ledger' }) {
  const db = new FakePgDatabase()
  const migrations = await localFixtures(t, entries)
  await applyMigrations(db.connect(), migrations, options)
  return { db, migrations }
}

async function captureConsoleError(action) {
  const logged = []
  const originalError = console.error
  console.error = (...args) => logged.push(args.join(' '))
  try {
    await action()
  } finally {
    console.error = originalError
  }
  return logged
}

async function captureConsoleLog(action) {
  const logged = []
  const originalLog = console.log
  console.log = (...args) => logged.push(args.join(' '))
  try {
    await action()
  } finally {
    console.log = originalLog
  }
  return logged
}

function assertMigrationError(promise, {
  code,
  file,
  version,
  connection,
  cleanupFailures,
  match = [],
  notMatch,
}) {
  return assert.rejects(promise, error => {
    assert.ok(error instanceof MigrationError)
    assert.equal(error.code, code)
    assert.equal(error.cause, undefined)
    if (file !== undefined) assert.equal(error.file, file)
    if (version !== undefined) assert.equal(error.version, version)
    if (connection !== undefined) assert.equal(error.connection, connection)
    if (cleanupFailures !== undefined) assert.deepEqual(error.cleanupFailures, cleanupFailures)
    for (const pattern of Array.isArray(match) ? match : [match]) {
      assert.match(error.message, pattern)
    }
    if (notMatch !== undefined) {
      const serialized = JSON.stringify({ message: error.message, ...error })
      assert.doesNotMatch(serialized, notMatch)
    }
    return true
  })
}

function parseTimeoutMs(value) {
  const match = /^([0-9]+)ms$/u.exec(value ?? '')
  return match ? Number(match[1]) : 0
}

// In-memory PostgreSQL double implementing the exact session, advisory-lock,
// transaction, and ledger semantics applyMigrations relies on.
class FakePgDatabase {
  constructor() {
    this.tableExists = false
    this.ledger = new Map()
    this.appliedSql = []
    this.locks = new Map()
    this.waiters = new Map()
  }

  lockId(params) {
    assert.equal(params?.length, 2, 'advisory lock calls must pass two integer keys')
    return `${params[0]}:${params[1]}`
  }

  acquireLock(client, params) {
    const key = this.lockId(params)
    const holder = this.locks.get(key)
    if (holder === undefined || holder === client) {
      this.locks.set(key, client)
      return Promise.resolve({ rows: [{ pg_advisory_lock: '' }] })
    }
    const timeoutMs = client.lockTimeoutMs
    return new Promise((resolve, reject) => {
      const queue = this.waiters.get(key) ?? []
      const waiter = {
        client,
        resolve,
        timer: timeoutMs > 0
          ? setTimeout(() => {
              const list = this.waiters.get(key)
              if (list) {
                const index = list.indexOf(waiter)
                if (index !== -1) list.splice(index, 1)
              }
              const err = new Error('canceling statement due to lock timeout: postgresql://app:TopSecretPass99@db.internal:5432/ledger')
              err.code = '55P03'
              err.detail = 'Process holding advisory lock on confidential_table'
              reject(err)
            }, timeoutMs)
          : null,
      }
      queue.push(waiter)
      this.waiters.set(key, queue)
    })
  }

  releaseLock(client, params) {
    const key = this.lockId(params)
    if (this.locks.get(key) !== client) {
      return { rows: [{ unlocked: false }] }
    }
    const queue = this.waiters.get(key)
    if (queue && queue.length > 0) {
      const next = queue.shift()
      if (next.timer) clearTimeout(next.timer)
      this.locks.set(key, next.client)
      next.resolve({ rows: [{ pg_advisory_lock: '' }] })
    } else {
      this.locks.delete(key)
    }
    return { rows: [{ unlocked: true }] }
  }

  connect(hooks = {}) {
    return new FakePgClient(this, hooks)
  }
}

class FakePgClient {
  constructor(db, hooks = {}) {
    this.db = db
    this.hooks = hooks
    this.queries = []
    this.lockTimeoutMs = 0
    this.inTransaction = false
    this.stagedTableExists = false
    this.stagedSql = []
    this.stagedLedger = null
    this.ended = false
    this.endCount = 0
  }

  async end() {
    this.endCount += 1
    if (this.hooks.beforeEnd) {
      await this.hooks.beforeEnd({ client: this })
    }
    this.ended = true
  }

  async query(text, params) {
    assert.equal(this.ended, false, 'cannot query after client.end()')
    const hasParams = arguments.length >= 2 && params !== undefined
    this.queries.push({ text, params: hasParams ? [...params] : undefined, hasParams })
    if (this.hooks.beforeQuery) {
      const override = await this.hooks.beforeQuery({ text, params, hasParams, client: this })
      if (override !== undefined) return override
    }

    const normalized = text.trim()

    if (/^SELECT\s+set_config\('lock_timeout',\s*\$1,\s*false\)$/iu.test(normalized)) {
      this.lockTimeoutMs = parseTimeoutMs(params?.[0])
      return { rows: [{ set_config: params?.[0] }] }
    }

    if (/^RESET\s+lock_timeout$/iu.test(normalized)) {
      this.lockTimeoutMs = 0
      return { rows: [] }
    }

    if (/^SELECT\s+pg_advisory_lock\(\$1(?:::integer)?,\s*\$2(?:::integer)?\)$/iu.test(normalized)) {
      return this.db.acquireLock(this, params)
    }

    if (/^SELECT\s+pg_advisory_unlock\(\$1(?:::integer)?,\s*\$2(?:::integer)?\)(?:\s+AS\s+unlocked)?$/iu.test(normalized)) {
      return this.db.releaseLock(this, params)
    }

    if (/^SELECT\s+to_regclass\('public\.registry_migrations'\)\s+IS\s+NOT\s+NULL\s+AS\s+exists$/iu.test(normalized)) {
      const exists = this.inTransaction ? this.stagedTableExists : this.db.tableExists
      return { rows: [{ exists }] }
    }

    if (/^SELECT\s+to_regclass\('public\.registry_migrations'\)(?:\s+AS\s+([a-z_][a-z0-9_]*))?$/iu.test(normalized)) {
      const match = /^SELECT\s+to_regclass\('public\.registry_migrations'\)(?:\s+AS\s+([a-z_][a-z0-9_]*))?$/iu.exec(normalized)
      const column = match[1] ?? 'to_regclass'
      const exists = this.inTransaction ? this.stagedTableExists : this.db.tableExists
      return { rows: [{ [column]: exists ? 'public.registry_migrations' : null }] }
    }

    if (/^CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+public\.registry_migrations\b/iu.test(normalized)) {
      assert.equal(this.inTransaction, true, 'ledger CREATE TABLE must run inside the first migration transaction')
      assert.match(normalized, /\bversion\s+int(?:eger)?\s+primary\s+key\b/iu)
      assert.match(normalized, /\bname\s+text\b/iu)
      assert.match(normalized, /\bsha256\s+text\b/iu)
      assert.match(normalized, /\bapplied_at\s+timestamptz\b/iu)
      this.stagedTableExists = true
      return { rows: [] }
    }

    if (/^SELECT\s+version,\s*name,\s*sha256\s+FROM\s+public\.registry_migrations\s+ORDER\s+BY\s+version\s+ASC$/iu.test(normalized)) {
      assert.equal(this.db.tableExists, true, 'ledger table must exist before reading it')
      const rows = [...this.db.ledger.values()]
        .sort((a, b) => a.version - b.version)
        .map(row => ({ ...row }))
      return { rows }
    }

    if (normalized === 'BEGIN') {
      assert.equal(this.inTransaction, false, 'nested BEGIN is not allowed')
      this.inTransaction = true
      this.stagedTableExists = this.db.tableExists
      this.stagedSql = []
      this.stagedLedger = new Map(this.db.ledger)
      return { rows: [] }
    }

    if (normalized === 'COMMIT') {
      assert.equal(this.inTransaction, true, 'COMMIT without active transaction')
      this.db.tableExists = this.stagedTableExists
      this.db.appliedSql.push(...this.stagedSql)
      this.db.ledger = this.stagedLedger
      this.inTransaction = false
      this.stagedTableExists = false
      this.stagedSql = []
      this.stagedLedger = null
      return { rows: [] }
    }

    if (normalized === 'ROLLBACK') {
      assert.equal(this.inTransaction, true, 'ROLLBACK without active transaction')
      this.inTransaction = false
      this.stagedTableExists = false
      this.stagedSql = []
      this.stagedLedger = null
      return { rows: [] }
    }

    if (/^INSERT\s+INTO\s+public\.registry_migrations\s*\(\s*version,\s*name,\s*sha256,\s*applied_at\s*\)\s*VALUES\s*\(\s*\$1,\s*\$2,\s*\$3,\s*now\(\)\s*\)$/iu.test(normalized)) {
      assert.equal(this.inTransaction, true, 'ledger INSERT must run inside the migration transaction')
      assert.equal(this.stagedTableExists, true, 'ledger table must exist before inserting a ledger row')
      const [version, name, digest] = params
      if (this.stagedLedger.has(version)) {
        const err = new Error(`duplicate key value violates unique constraint "registry_migrations_pkey": (${version})`)
        err.code = '23505'
        throw err
      }
      this.stagedLedger.set(version, { version, name, sha256: digest, applied_at: new Date().toISOString() })
      return { rows: [] }
    }

    // Ordinary migration SQL statement(s) must run inside a transaction using the
    // pg simple-query protocol (no parameter array) so multi-statement files work.
    assert.equal(this.inTransaction, true, `migration SQL must execute inside a transaction: ${normalized}`)
    assert.equal(hasParams, false, 'migration SQL must use simple query protocol with no parameters')
    this.stagedSql.push(text)
    return { rows: [] }
  }
}

test('applies validated migrations in numeric order, one transaction per file with ledger insert, and is an exact no-op on second run', async t => {
  const db = new FakePgDatabase()
  const client = db.connect()
  const baseEntries = [
    ['0000_bootstrap.sql', '-- bootstrap\nCREATE TABLE items (id int primary key);\n'],
    ['0002_create_notes.sql', 'CREATE TABLE notes (id int);\nCREATE INDEX notes_id_idx ON notes (id);\n'],
    ['0010_add_audit.sql', 'ALTER TABLE items ADD COLUMN created_at timestamptz;\n'],
  ]
  const migrations = await localFixtures(t, baseEntries)

  const first = await applyMigrations(client, migrations, { connection: 'ledger' })
  assert.deepEqual(first, {
    applied: ['0000_bootstrap.sql', '0002_create_notes.sql', '0010_add_audit.sql'],
    skipped: [],
  })

  // Lock timeout was bounded at 60s during lock acquisition and reset before ledger/SQL.
  assert.equal(DEFAULT_LOCK_TIMEOUT_MS, 60_000)
  assert.equal(client.queries[0].text, "SELECT set_config('lock_timeout', $1, false)")
  assert.deepEqual(client.queries[0].params, ['60000ms'])
  assert.equal(client.queries[1].text, 'SELECT pg_advisory_lock($1::integer, $2::integer)')
  assert.deepEqual(client.queries[1].params, [...MIGRATION_LOCK_KEY])
  assert.equal(client.queries[2].text, 'RESET lock_timeout')
  assert.equal(client.lockTimeoutMs, 0)

  // Ledger holds exact version, name, sha256 and applied_at.
  assert.deepEqual([...db.ledger.keys()], [0, 2, 10])
  for (const entry of migrations) {
    const version = Number(entry.name.slice(0, 4))
    const row = db.ledger.get(version)
    assert.equal(row.version, version)
    assert.equal(row.name, entry.name)
    assert.equal(row.sha256, sha256(entry.bytes))
    assert.equal(typeof row.applied_at, 'string')
  }

  // SQL ran in exact ascending numeric order, one transaction per file.
  assert.deepEqual(db.appliedSql, migrations.map(entry => entry.bytes.toString('utf8')))
  const txMarkers = client.queries
    .map(q => q.text.trim())
    .filter(sql => sql === 'BEGIN' || sql === 'COMMIT' || sql.startsWith('INSERT INTO public.registry_migrations'))
  assert.deepEqual(
    txMarkers.map(sql => sql.startsWith('INSERT') ? 'INSERT' : sql),
    ['BEGIN', 'INSERT', 'COMMIT', 'BEGIN', 'INSERT', 'COMMIT', 'BEGIN', 'INSERT', 'COMMIT'],
  )

  // Advisory lock was released on exit.
  assert.equal(db.locks.size, 0)
  assert.equal(client.queries.at(-1).text, 'SELECT pg_advisory_unlock($1::integer, $2::integer) AS unlocked')

  // Second run is an exact no-op: no CREATE TABLE, no BEGIN, no SQL, no INSERT, no COMMIT.
  const secondClient = db.connect()
  const second = await applyMigrations(secondClient, migrations, { connection: 'ledger' })
  assert.deepEqual(second, {
    applied: [],
    skipped: ['0000_bootstrap.sql', '0002_create_notes.sql', '0010_add_audit.sql'],
  })
  assert.equal(secondClient.queries.some(q => /CREATE\s+TABLE/iu.test(q.text)), false)
  assert.equal(secondClient.queries.some(q => q.text.trim() === 'BEGIN'), false)
  assert.equal(secondClient.queries.some(q => q.text.includes('INSERT INTO public.registry_migrations')), false)
  assert.equal(db.appliedSql.length, 3)
  assert.equal(db.locks.size, 0)

  // Incremental run applies only newly added migrations.
  const incremental = await localFixtures(t, [
    ...baseEntries,
    ['0011_add_status.sql', 'ALTER TABLE items ADD COLUMN status text;\n'],
  ])
  const third = await applyMigrations(db.connect(), incremental, { connection: 'ledger' })
  assert.deepEqual(third, {
    applied: ['0011_add_status.sql'],
    skipped: ['0000_bootstrap.sql', '0002_create_notes.sql', '0010_add_audit.sql'],
  })
  assert.equal(db.appliedSql.length, 4)
  assert.equal(db.locks.size, 0)
})

test('serializes concurrent hosts with the advisory lock and refuses with migrations.locked on timeout', async t => {
  const db = new FakePgDatabase()
  const migrations = await localFixtures(t, [['0001_init.sql', 'CREATE TABLE accounts (id int);\n']])

  // First host pauses inside its migration SQL while holding the advisory lock.
  let releaseFirst
  let firstInSql
  const enteredFirstSql = new Promise(resolve => { firstInSql = resolve })
  const firstClient = db.connect({
    async beforeQuery({ text }) {
      if (text.includes('CREATE TABLE accounts')) {
        firstInSql()
        await new Promise(resolve => { releaseFirst = resolve })
      }
    },
  })
  const firstRun = applyMigrations(firstClient, migrations, { connection: 'ledger' })
  await enteredFirstSql

  // A competing host with a short lock timeout stops with migrations.locked.
  const timedOutClient = db.connect()
  await assertMigrationError(
    applyMigrations(timedOutClient, migrations, { connection: 'ledger', lockTimeoutMs: 25 }),
    {
      code: MIGRATION_ERROR_CODES.locked,
      connection: 'ledger',
      cleanupFailures: [],
      match: /lock/iu,
      notMatch: /TopSecretPass99|confidential_table|canceling statement/iu,
    },
  )
  assert.equal(MIGRATION_ERROR_CODES.locked, 'migrations.locked')
  assert.equal(timedOutClient.lockTimeoutMs, 0)
  assert.equal(timedOutClient.queries.some(q => q.text.includes('pg_advisory_unlock')), false)
  assert.equal(timedOutClient.queries.some(q => q.text.includes('registry_migrations')), false)
  assert.equal(timedOutClient.queries.at(-1).text, 'RESET lock_timeout')

  // Second host waits cleanly while first holds the lock, then observes committed work as no-op.
  const secondRun = applyMigrations(db.connect(), migrations, { connection: 'ledger', lockTimeoutMs: 2_000 })
  releaseFirst()

  const [firstResult, secondResult] = await Promise.all([firstRun, secondRun])
  assert.deepEqual(firstResult, { applied: ['0001_init.sql'], skipped: [] })
  assert.deepEqual(secondResult, { applied: [], skipped: ['0001_init.sql'] })
  assert.equal(db.appliedSql.length, 1)
  assert.equal(db.locks.size, 0)
})

test('compares every prior entry before decoding or executing new work and refuses modified applied files with migrations.changed', async t => {
  const { db } = await appliedDatabase(t, [
    ['0001_init.sql', 'CREATE TABLE t1 (id int);\n'],
    ['0002_second.sql', 'CREATE TABLE t2 (id int);\n'],
  ])

  // Modify 0002_second.sql AND add a new 0003_third.sql; no new work may start.
  const modified = await localFixtures(t, [
    ['0001_init.sql', 'CREATE TABLE t1 (id int);\n'],
    ['0002_second.sql', 'CREATE TABLE t2 (id bigint);\n'],
    ['0003_third.sql', 'CREATE TABLE t3 (id int);\n'],
  ])
  const client = db.connect()
  await assertMigrationError(
    applyMigrations(client, modified, { connection: 'ledger' }),
    {
      code: 'migrations.changed',
      file: '0002_second.sql',
      version: 2,
      connection: 'ledger',
      match: /0002_second\.sql/u,
      notMatch: /CREATE TABLE|bigint/iu,
    },
  )
  assert.equal(client.queries.some(q => q.text.trim() === 'BEGIN'), false)
  assert.equal(db.appliedSql.length, 2)
  assert.equal(db.locks.size, 0)

  // A modified prior file with invalid UTF-8 bytes still classifies as migrations.changed before decoding SQL.
  const modifiedInvalidUtf8 = await localFixtures(t, [
    ['0001_init.sql', 'CREATE TABLE t1 (id int);\n'],
    ['0002_second.sql', Buffer.from([0xff, 0xfe, 0x00])],
  ])
  await assertMigrationError(
    applyMigrations(db.connect(), modifiedInvalidUtf8, { connection: 'ledger' }),
    { code: 'migrations.changed', file: '0002_second.sql', version: 2, match: /0002_second\.sql/u },
  )
  assert.equal(db.locks.size, 0)
})

test('refuses removed applied files with migrations.missing before any new work, including when the folder is empty', async t => {
  const { db } = await appliedDatabase(t, [
    ['0001_init.sql', 'CREATE TABLE t1 (id int);\n'],
    ['0002_second.sql', 'CREATE TABLE t2 (id int);\n'],
  ])

  const missingOne = await localFixtures(t, [
    ['0001_init.sql', 'CREATE TABLE t1 (id int);\n'],
    ['0003_third.sql', 'CREATE TABLE t3 (id int);\n'],
  ])
  const client = db.connect()
  await assertMigrationError(
    applyMigrations(client, missingOne, { connection: 'ledger' }),
    { code: 'migrations.missing', file: '0002_second.sql', version: 2, match: /0002_second\.sql/u },
  )
  assert.equal(client.queries.some(q => q.text.trim() === 'BEGIN'), false)
  assert.equal(db.appliedSql.length, 2)
  assert.equal(db.locks.size, 0)

  // Even when all migration files are removed (empty array), prior ledger entries are checked.
  await assertMigrationError(
    applyMigrations(db.connect(), [], { connection: 'ledger' }),
    { code: 'migrations.missing', file: '0001_init.sql', version: 1, match: /0001_init\.sql/u },
  )
  assert.equal(db.locks.size, 0)
})

test('refuses a same-version rename with migrations.changed even when file bytes are identical', async t => {
  const sql = 'CREATE TABLE entities (id int);\n'
  const { db } = await appliedDatabase(t, [['0001_init.sql', sql]])

  const renamed = await localFixtures(t, [
    ['0001_bootstrap.sql', sql],
    ['0002_after.sql', 'CREATE TABLE after_rename (id int);\n'],
  ])
  const client = db.connect()
  await assertMigrationError(
    applyMigrations(client, renamed, { connection: 'ledger' }),
    {
      code: 'migrations.changed',
      file: '0001_init.sql',
      version: 1,
      match: [/0001_init\.sql/u, /0001_bootstrap\.sql/u],
    },
  )
  assert.equal(client.queries.some(q => q.text.trim() === 'BEGIN'), false)
  assert.equal(db.appliedSql.length, 1)
  assert.equal(db.locks.size, 0)
})

test('computes sha256 digest over exact raw bytes without normalizing line endings, whitespace, or BOM', async t => {
  const lf = Buffer.from('CREATE TABLE exact_bytes (id int);\n', 'utf8')
  const crlf = Buffer.from('CREATE TABLE exact_bytes (id int);\r\n', 'utf8')
  const trailingSpace = Buffer.from('CREATE TABLE exact_bytes (id int); \n', 'utf8')
  const withBom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), lf])

  const { db } = await appliedDatabase(t, [['0001_exact.sql', lf]], {})
  assert.equal(db.ledger.get(1).sha256, sha256(lf))

  for (const variant of [crlf, trailingSpace, withBom]) {
    const changed = await localFixtures(t, [['0001_exact.sql', variant]])
    await assertMigrationError(
      applyMigrations(db.connect(), changed),
      { code: 'migrations.changed', file: '0001_exact.sql' },
    )
  }

  // Applying a file that begins with a UTF-8 BOM records the digest of the raw bytes including BOM.
  const { db: bomDb } = await appliedDatabase(t, [['0001_bom.sql', withBom]], {})
  assert.equal(bomDb.ledger.get(1).sha256, sha256(withBom))
  assert.notEqual(bomDb.ledger.get(1).sha256, sha256(lf))
})

test('snapshots supplied bytes before hashing and any await so caller mutation cannot diverge SQL from the ledger digest', async () => {
  const originalBytes = Buffer.from('SELECT 1;\n', 'utf8')
  const expectedDigest = sha256(originalBytes)
  const mutableBuffer = Buffer.from(originalBytes)

  const db = new FakePgDatabase()
  let mutated = false
  const client = db.connect({
    async beforeQuery() {
      if (!mutated) {
        mutated = true
        // Mutate the caller's Buffer during the first async query.
        mutableBuffer.write('SELECT 2;\n', 'utf8')
      }
    },
  })

  const result = await applyMigrations(client, [{ name: '0001_snapshot.sql', bytes: mutableBuffer }], {
    connection: 'ledger',
  })
  assert.deepEqual(result, { applied: ['0001_snapshot.sql'], skipped: [] })
  assert.equal(mutated, true)
  assert.deepEqual(db.appliedSql, ['SELECT 1;\n'])
  assert.equal(db.ledger.get(1).sha256, expectedDigest)
  assert.equal(db.locks.size, 0)

  // Same guarantee for a Uint8Array subarray carrying a UTF-8 BOM and CRLF line endings.
  const bomCrlf = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('SELECT 3;\r\n', 'utf8')])
  const expectedBomDigest = sha256(bomCrlf)
  const padded = Buffer.concat([Buffer.from('XX'), bomCrlf, Buffer.from('YY')])
  const mutableView = new Uint8Array(padded.buffer, padded.byteOffset + 2, bomCrlf.byteLength)
  const bomDb = new FakePgDatabase()
  let bomMutated = false
  const bomClient = bomDb.connect({
    async beforeQuery() {
      if (!bomMutated) {
        bomMutated = true
        mutableView.fill(0x58)
      }
    },
  })

  await applyMigrations(bomClient, [{ name: '0001_bom_crlf.sql', bytes: mutableView }], {
    connection: 'ledger',
  })
  assert.deepEqual(bomDb.appliedSql, ['SELECT 3;\r\n'])
  assert.equal(bomDb.ledger.get(1).sha256, expectedBomDigest)
  assert.equal(bomDb.locks.size, 0)
})

test('rolls back a failed migration, stops before later files, and releases the lock', async t => {
  const db = new FakePgDatabase()
  const migrations = await localFixtures(t, [
    ['0001_first.sql', 'CREATE TABLE first_ok (id int);\n'],
    ['0002_broken.sql', "INSERT INTO secret_table VALUES ('ssn-123-45-6789');\n"],
    ['0003_never.sql', 'CREATE TABLE never_runs (id int);\n'],
  ])
  const client = db.connect({
    beforeQuery({ text }) {
      if (text.includes('secret_table')) {
        const err = new Error('relation "secret_table" does not exist in postgresql://rw:SecretPw@db:5432/app')
        err.code = '42P01'
        err.detail = 'Key (ssn)=(123-45-6789) leaked detail'
        throw err
      }
    },
  })

  await assertMigrationError(
    applyMigrations(client, migrations, { connection: 'ledger' }),
    {
      code: 'migrations.failed',
      file: '0002_broken.sql',
      version: 2,
      cleanupFailures: [],
      match: /0002_broken\.sql/u,
      notMatch: /secret_table|SecretPw|ssn-123|42P01|does not exist/iu,
    },
  )

  // File 1 committed; file 2 rolled back; file 3 never started; lock released.
  assert.deepEqual([...db.ledger.keys()], [1])
  assert.deepEqual(db.appliedSql, ['CREATE TABLE first_ok (id int);\n'])
  assert.equal(client.queries.some(q => q.text.trim() === 'ROLLBACK'), true)
  assert.equal(client.queries.some(q => q.text.includes('never_runs')), false)
  assert.equal(client.inTransaction, false)
  assert.equal(db.locks.size, 0)
})

test('rolls back migration SQL when ledger insert or commit fails and does not run later files', async t => {
  for (const failOn of ['INSERT INTO public.registry_migrations', 'COMMIT']) {
    const db = new FakePgDatabase()
    const migrations = await localFixtures(t, [
      ['0001_first.sql', 'CREATE TABLE t1 (id int);\n'],
      ['0002_second.sql', 'CREATE TABLE t2 (id int);\n'],
    ])
    const client = db.connect({
      beforeQuery({ text }) {
        if (text.includes(failOn)) {
          throw new Error(`raw driver ${failOn} error with postgresql://u:p@h/db`)
        }
      },
    })

    await assertMigrationError(
      applyMigrations(client, migrations, { connection: 'ledger' }),
      {
        code: 'migrations.failed',
        file: '0001_first.sql',
        version: 1,
        notMatch: /raw driver|postgresql:\/\//iu,
      },
    )

    assert.equal(db.tableExists, false)
    assert.equal((await db.connect().query("SELECT to_regclass('public.registry_migrations')")).rows[0].to_regclass, null)
    assert.equal(db.ledger.size, 0)
    assert.deepEqual(db.appliedSql, [])
    assert.equal(client.queries.some(q => q.text.trim() === 'ROLLBACK'), true)
    assert.equal(client.queries.some(q => q.text.includes('CREATE TABLE t2')), false)
    assert.equal(db.locks.size, 0)
  }
})

test('preserves original error classification while reporting rollback and unlock cleanup failures without leaking raw errors', async t => {
  // 1. Migration SQL failure + ROLLBACK failure + unlock failure.
  {
    const db = new FakePgDatabase()
    const migrations = await localFixtures(t, [
      ['0001_broken.sql', "SELECT 'secret-sql-payload';\n"],
      ['0002_after.sql', 'SELECT 1;\n'],
    ])
    const cleanupEvents = []
    const client = db.connect({
      beforeQuery({ text }) {
        if (text.includes('secret-sql-payload')) throw new Error('raw sql failure secret-sql-payload')
        if (text.trim() === 'ROLLBACK') throw new Error('raw rollback failure postgresql://u:p@db/app')
        if (text.includes('pg_advisory_unlock')) throw new Error('raw unlock failure secret-session-token')
      },
    })

    await assertMigrationError(
      applyMigrations(client, migrations, {
        connection: 'ledger',
        onCleanupError: event => cleanupEvents.push(event),
      }),
      {
        code: 'migrations.failed',
        file: '0001_broken.sql',
        version: 1,
        cleanupFailures: ['rollback', 'unlock'],
        notMatch: /secret-sql-payload|raw rollback|raw unlock|postgresql:\/\/|secret-session-token/iu,
      },
    )

    assert.equal(client.queries.some(q => q.text.includes('pg_advisory_unlock')), true)
    assert.deepEqual(cleanupEvents, [
      { step: 'rollback', connection: 'ledger', file: '0001_broken.sql', version: 1 },
      { step: 'unlock', connection: 'ledger' },
    ])
  }

  // 2. migrations.changed preserved when pg_advisory_unlock returns unlocked: false.
  {
    const { db } = await appliedDatabase(t, [['0001_init.sql', 'SELECT 1;\n']])
    const changed = await localFixtures(t, [['0001_init.sql', 'SELECT 2;\n']])
    const cleanupEvents = []
    const client = db.connect({
      beforeQuery({ text }) {
        if (text.includes('pg_advisory_unlock')) return { rows: [{ unlocked: false }] }
      },
    })
    await assertMigrationError(
      applyMigrations(client, changed, {
        connection: 'ledger',
        onCleanupError: event => cleanupEvents.push(event),
      }),
      { code: 'migrations.changed', file: '0001_init.sql', cleanupFailures: ['unlock'] },
    )
    assert.deepEqual(cleanupEvents, [{ step: 'unlock', connection: 'ledger' }])
  }

  // 3. migrations.locked preserved when RESET lock_timeout also fails.
  {
    const db = new FakePgDatabase()
    const migrations = await localFixtures(t, [['0001_init.sql', 'SELECT 1;\n']])
    const cleanupEvents = []
    const client = db.connect({
      beforeQuery({ text }) {
        if (text.includes('pg_advisory_lock')) {
          const err = new Error('canceling statement due to lock timeout')
          err.code = '55P03'
          throw err
        }
        if (text.trim() === 'RESET lock_timeout') throw new Error('raw reset failure')
      },
    })
    await assertMigrationError(
      applyMigrations(client, migrations, {
        connection: 'ledger',
        onCleanupError: event => cleanupEvents.push(event),
      }),
      {
        code: 'migrations.locked',
        cleanupFailures: ['reset-lock-timeout'],
        notMatch: /raw reset|canceling statement/iu,
      },
    )
    assert.deepEqual(cleanupEvents, [{ step: 'reset-lock-timeout', connection: 'ledger' }])
  }

  // 4. Unlock failure after an otherwise successful run fails visibly and reports cleanup.
  {
    const db = new FakePgDatabase()
    const migrations = await localFixtures(t, [['0001_init.sql', 'SELECT 1;\n']])
    const cleanupEvents = []
    const client = db.connect({
      beforeQuery({ text }) {
        if (text.includes('pg_advisory_unlock')) throw new Error('raw unlock failure after commit')
      },
    })
    await assertMigrationError(
      applyMigrations(client, migrations, {
        connection: 'ledger',
        onCleanupError: event => cleanupEvents.push(event),
      }),
      {
        code: 'migrations.failed',
        cleanupFailures: ['unlock'],
        notMatch: /raw unlock/iu,
      },
    )
    assert.deepEqual(cleanupEvents, [{ step: 'unlock', connection: 'ledger' }])
  }

  // 5. Default cleanup reporter writes value-free output to console.error, and a throwing
  // onCleanupError callback emits a value-free fallback diagnostic while preserving classification and unlock.
  {
    const db = new FakePgDatabase()
    const migrations = await localFixtures(t, [['0001_broken.sql', 'SELECT 1;\n']])
    const failSqlAndRollback = () => db.connect({
      beforeQuery({ text }) {
        if (text.includes('SELECT 1;')) throw new Error('raw-driver-secret-a')
        if (text.trim() === 'ROLLBACK') throw new Error('raw-driver-secret-b')
      },
    })

    const defaultLogged = await captureConsoleError(() =>
      assertMigrationError(
        applyMigrations(failSqlAndRollback(), migrations, { connection: 'ledger' }),
        { code: 'migrations.failed', file: '0001_broken.sql', cleanupFailures: ['rollback'] },
      ),
    )
    assert.equal(defaultLogged.length, 1)
    assert.match(defaultLogged[0], /rollback/u)
    assert.match(defaultLogged[0], /0001_broken\.sql/u)
    assert.doesNotMatch(defaultLogged[0], /raw-driver-secret/u)
    assert.equal(db.locks.size, 0)

    const fallbackLogged = await captureConsoleError(() =>
      assertMigrationError(
        applyMigrations(failSqlAndRollback(), migrations, {
          connection: 'ledger',
          onCleanupError() { throw new Error('reporter-secret-payload') },
        }),
        { code: 'migrations.failed', file: '0001_broken.sql', cleanupFailures: ['rollback'] },
      ),
    )
    assert.equal(fallbackLogged.length, 1)
    assert.match(fallbackLogged[0], /rollback/u)
    assert.match(fallbackLogged[0], /0001_broken\.sql/u)
    assert.match(fallbackLogged[0], /reporter/u)
    assert.doesNotMatch(fallbackLogged[0], /reporter-secret-payload|raw-driver-secret/iu)
    assert.equal(db.locks.size, 0)
  }
})

test('emits value-free diagnostics for invalid UTF-8, NUL bytes, non-timeout lock errors, ledger errors, and malformed ledger rows', async t => {
  // Invalid UTF-8 bytes in an unapplied file.
  {
    const db = new FakePgDatabase()
    const invalidUtf8 = await localFixtures(t, [['0001_bad_utf8.sql', Buffer.from([0xff, 0xfe, 0x00])]])
    const client = db.connect()
    await assertMigrationError(
      applyMigrations(client, invalidUtf8, { connection: 'ledger' }),
      { code: 'migrations.failed', file: '0001_bad_utf8.sql', match: [/0001_bad_utf8\.sql/u, /UTF-8/u] },
    )
    assert.equal(client.queries.some(q => q.text.trim() === 'BEGIN'), false)
    assert.equal(db.locks.size, 0)
  }

  // Non-55P03 lock acquisition error is migrations.failed, never migrations.locked.
  {
    const db = new FakePgDatabase()
    const migrations = await localFixtures(t, [['0001_init.sql', 'SELECT 1;\n']])
    const client = db.connect({
      beforeQuery({ text }) {
        if (text.includes('pg_advisory_lock')) {
          const err = new Error('password authentication failed for user "secret_user"')
          err.code = '28P01'
          throw err
        }
      },
    })
    await assertMigrationError(
      applyMigrations(client, migrations, { connection: 'ledger' }),
      { code: 'migrations.failed', notMatch: /secret_user|28P01|password/iu },
    )
    assert.equal(client.lockTimeoutMs, 0)
  }

  // Corrupted ledger row carrying sensitive text never echoes that text.
  {
    const db = new FakePgDatabase()
    db.tableExists = true
    db.ledger.set(1, {
      version: 1,
      name: "SELECT 'leaked-ledger-secret'",
      sha256: 'not-a-digest-secret-value',
      applied_at: new Date().toISOString(),
    })
    const migrations = await localFixtures(t, [['0001_init.sql', 'SELECT 1;\n']])
    await assertMigrationError(
      applyMigrations(db.connect(), migrations, { connection: 'ledger' }),
      { code: 'migrations.failed', notMatch: /leaked-ledger-secret|not-a-digest/iu },
    )
    assert.equal(db.locks.size, 0)
  }

  // NUL byte in an unapplied migration file is refused before BEGIN and releases the lock.
  {
    const db = new FakePgDatabase()
    const withNul = await localFixtures(t, [['0001_nul.sql', Buffer.from('SELECT 1;\0DROP TABLE users;', 'utf8')]])
    const client = db.connect()
    await assertMigrationError(
      applyMigrations(client, withNul, { connection: 'ledger' }),
      { code: 'migrations.failed', file: '0001_nul.sql', notMatch: /DROP TABLE|SELECT 1/iu },
    )
    assert.equal(client.queries.some(q => q.text.trim() === 'BEGIN'), false)
    assert.equal(db.locks.size, 0)
  }

  // SQLSTATE 55P03 inside migration SQL is classified as migrations.failed, not migrations.locked.
  {
    const db = new FakePgDatabase()
    const migrations = await localFixtures(t, [['0001_table_lock.sql', 'ALTER TABLE busy ADD COLUMN x int;\n']])
    const client = db.connect({
      beforeQuery({ text }) {
        if (text.includes('ALTER TABLE busy')) {
          const err = new Error('canceling statement due to lock timeout on relation busy')
          err.code = '55P03'
          throw err
        }
      },
    })
    await assertMigrationError(
      applyMigrations(client, migrations, { connection: 'ledger' }),
      { code: 'migrations.failed', file: '0001_table_lock.sql', notMatch: /ALTER TABLE|relation busy/iu },
    )
    assert.equal(client.queries.some(q => q.text.trim() === 'ROLLBACK'), true)
    assert.equal(db.locks.size, 0)
  }

  // Failure during RESET lock_timeout, ledger check, ledger creation, or ledger read still releases the lock with value-free errors.
  for (const { match, tableExists } of [
    { match: 'RESET lock_timeout', tableExists: false },
    { match: "to_regclass('public.registry_migrations')", tableExists: false },
    { match: 'CREATE TABLE IF NOT EXISTS public.registry_migrations', tableExists: false },
    { match: 'SELECT version, name, sha256', tableExists: true },
  ]) {
    const db = new FakePgDatabase()
    db.tableExists = tableExists
    const migrations = await localFixtures(t, [['0001_init.sql', 'SELECT 1;\n']])
    const client = db.connect({
      beforeQuery({ text }) {
        if (text.includes(match)) {
          throw new Error(`secret driver detail for ${match} postgresql://u:pw@db/app`)
        }
      },
    })
    await assertMigrationError(
      applyMigrations(client, migrations, { connection: 'ledger' }),
      { code: 'migrations.failed', notMatch: /secret driver detail|postgresql:\/\//iu },
    )
    assert.equal(db.locks.size, 0)
  }

  // Malformed to_regclass response fails cleanly without touching the database further.
  {
    const db = new FakePgDatabase()
    const migrations = await localFixtures(t, [['0001_init.sql', 'SELECT 1;\n']])
    const client = db.connect({
      beforeQuery({ text }) {
        if (text.includes("to_regclass('public.registry_migrations')")) {
          return { rows: [{ exists: 'unexpected-secret-value' }] }
        }
      },
    })
    await assertMigrationError(
      applyMigrations(client, migrations, { connection: 'ledger' }),
      { code: 'migrations.failed', notMatch: /unexpected-secret-value/u },
    )
    assert.equal(db.locks.size, 0)
  }
})

test('rejects invalid caller arguments before touching the database', async () => {
  const db = new FakePgDatabase()
  const client = db.connect()

  await assert.rejects(applyMigrations(null, []), TypeError)
  await assert.rejects(applyMigrations(client, 'not-an-array'), TypeError)
  await assert.rejects(applyMigrations(client, [{ name: 'bad.sql', bytes: Buffer.from('SELECT 1;') }]), TypeError)
  await assert.rejects(applyMigrations(client, [{ name: '0001_init.sql', bytes: 'SELECT 1;' }]), TypeError)
  await assert.rejects(
    applyMigrations(client, [
      { name: '0002_b.sql', bytes: Buffer.from('SELECT 2;') },
      { name: '0001_a.sql', bytes: Buffer.from('SELECT 1;') },
    ]),
    TypeError,
  )
  await assert.rejects(
    applyMigrations(client, [
      { name: '0001_a.sql', bytes: Buffer.from('SELECT 1;') },
      { name: '0001_b.sql', bytes: Buffer.from('SELECT 1;') },
    ]),
    TypeError,
  )
  await assert.rejects(applyMigrations(client, [], { lockTimeoutMs: 0 }), TypeError)
  await assert.rejects(applyMigrations(client, [], { lockTimeoutMs: 1.5 }), TypeError)
  await assert.rejects(applyMigrations(client, [], { connection: 'BAD NAME' }), TypeError)
  assert.equal(client.queries.length, 0)
})

function assertManifestConnectionsError(input, { includes, excludes, label } = {}) {
  assert.throws(
    () => parseManifestConnections(input),
    error => {
      assert.ok(error instanceof ManifestConnectionsError, label)
      if (includes !== undefined) {
        assert.ok(
          error.message.includes(includes),
          `${label ? `${label}: ` : ''}expected "${error.message}" to include "${includes}"`,
        )
      }
      if (excludes !== undefined) {
        assert.equal(error.message.includes(excludes), false)
      }
      return true
    },
    label,
  )
}

const nullProto = fields => Object.assign(Object.create(null), fields)

test('parseManifestConnections accepts omitted, empty, and all valid shared fixture manifests with exact kind map and canonical migration paths', () => {
  for (const emptyInput of [undefined, {}]) {
    const parsed = parseManifestConnections(emptyInput)
    assert.ok(parsed.connections instanceof Map)
    assert.equal(parsed.connections.size, 0)
    assert.ok(parsed.migrations instanceof Map)
    assert.equal(parsed.migrations.size, 0)
    assert.deepEqual(parsed.migrationPaths, [])
    assert.equal(Object.isFrozen(parsed), true)
    assert.equal(Object.isFrozen(parsed.migrationPaths), true)
  }

  for (const fixtureCase of sharedConnectionMigrations.valid) {
    const input = structuredClone(fixtureCase.connections)
    const parsed = parseManifestConnections(input)

    // Kind map preserves the exact Map<name, kind> shape expected by connectionReferences and mountedConnections.
    const expectedKinds = new Map(Object.entries(fixtureCase.connections).map(([name, spec]) => [name, spec.kind]))
    assert.deepEqual(parsed.connections, expectedKinds, fixtureCase.label)

    const expectedMigrations = new Map()
    const expectedPaths = []
    for (const [name, spec] of Object.entries(fixtureCase.connections)) {
      if (!Object.hasOwn(spec, 'migrations')) continue
      const files = spec.migrations.files.map(fileName => ({
        version: Number.parseInt(fileName.slice(0, 4), 10),
        name: fileName,
        path: `migrations/${name}/${fileName}`,
      }))
      expectedMigrations.set(name, { directory: `migrations/${name}`, files })
      expectedPaths.push(...files.map(file => file.path))
    }
    expectedPaths.sort()

    assert.deepEqual(parsed.migrations, expectedMigrations, fixtureCase.label)
    assert.deepEqual(parsed.migrationPaths, expectedPaths, fixtureCase.label)

    // Mutating the caller's manifest object after parsing does not alter the parsed inventory.
    if (input.ledger?.migrations) {
      input.ledger.migrations.files.push('9999_mutated.sql')
      assert.deepEqual(parsed.migrations.get('ledger').files, expectedMigrations.get('ledger').files)
    }
  }

  // Canonical migration paths are sorted across multiple postgres connections regardless of object key order.
  const multi = parseManifestConnections({
    zeta: {
      kind: 'postgres',
      migrations: { directory: 'migrations/zeta', files: ['0002_second.sql', '0010_tenth.sql'] },
    },
    alpha: {
      kind: 'postgres',
      migrations: { directory: 'migrations/alpha', files: ['0000_first.sql'] },
    },
    plain: { kind: 'postgres' },
  })
  assert.deepEqual([...multi.connections.entries()], [['zeta', 'postgres'], ['alpha', 'postgres'], ['plain', 'postgres']])
  assert.deepEqual([...multi.migrations.keys()], ['zeta', 'alpha'])
  assert.deepEqual(multi.migrationPaths, [
    'migrations/alpha/0000_first.sql',
    'migrations/zeta/0002_second.sql',
    'migrations/zeta/0010_tenth.sql',
  ])
})

test('parseManifestConnections enforces exact connection identifier bounds including refusing trailing hyphens', () => {
  const oneChar = parseManifestConnections({ a: { kind: 'tcp' } })
  assert.deepEqual(oneChar.connections, new Map([['a', 'tcp']]))

  const maxName = 'a' + '-'.repeat(28) + '9'
  const maxParsed = parseManifestConnections({
    [maxName]: {
      kind: 'postgres',
      migrations: { directory: `migrations/${maxName}`, files: ['0001_init.sql'] },
    },
  })
  assert.deepEqual(maxParsed.connections, new Map([[maxName, 'postgres']]))
  assert.deepEqual(maxParsed.migrationPaths, [`migrations/${maxName}/0001_init.sql`])

  // Trailing hyphens (previously matched by host.mjs's broader regex) are refused at every length.
  for (const invalidName of ['a-', 'ledger-', 'a' + '-'.repeat(29)]) {
    assertManifestConnectionsError(
      { [invalidName]: { kind: 'postgres' } },
      { includes: 'connection declaration', excludes: invalidName, label: invalidName },
    )
  }
})

test('parseManifestConnections refuses every invalid manifest in the shared connection-migrations fixture with value-free messages', () => {
  assert.ok(sharedConnectionMigrations.refused.length > 0)
  for (const fixtureCase of sharedConnectionMigrations.refused) {
    assertManifestConnectionsError(fixtureCase.connections, {
      includes: fixtureCase.expected,
      label: fixtureCase.label,
    })
  }

  // Regression checks for grammatically exact refusal messages.
  assertManifestConnectionsError(
    { ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: [], extra: 1 } } },
    { includes: 'migrations for connection ledger carry an unexpected field' },
  )
  assertManifestConnectionsError(
    { ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: null } } },
    { includes: 'migration files for connection ledger must be an array' },
  )

  // Raw invalid values (secrets, paths, unexpected field names) are never echoed in error text.
  const canaries = [
    { input: { 'bad-secret-canary-': { kind: 'postgres' } }, canary: 'bad-secret-canary-' },
    { input: { ledger: { kind: 'postgres', secretFieldCanary: 'secretValueCanary' } }, canary: 'secretFieldCanary' },
    { input: { ledger: { kind: 'postgres', migrations: { directory: '/private/secret/path', files: [] } } }, canary: '/private/secret/path' },
    { input: { ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: ['secret_canary.sql'] } } }, canary: 'secret_canary.sql' },
  ]
  for (const { input, canary } of canaries) {
    assertManifestConnectionsError(input, { excludes: canary })
  }

  // Non-plain objects, prototype-inherited fields, __proto__ keys, own undefined migrations, and sparse arrays are refused.
  const nullProtoValid = nullProto({
    ledger: nullProto({
      kind: 'postgres',
      migrations: nullProto({
        directory: 'migrations/ledger',
        files: ['0001_init.sql'],
      }),
    }),
  })
  assert.deepEqual(parseManifestConnections(nullProtoValid).migrationPaths, ['migrations/ledger/0001_init.sql'])

  const sparseFiles = []
  sparseFiles.length = 1
  for (const [label, input, includes] of [
    ['Map connections', new Map(), 'connections'],
    ['Date connections', new Date(), 'connections'],
    ['inherited kind', { ledger: Object.create({ kind: 'postgres' }) }, 'connection declaration'],
    ['__proto__ key', JSON.parse('{"__proto__":{"kind":"postgres"}}'), 'connection declaration'],
    ['own undefined migrations', { ledger: { kind: 'postgres', migrations: undefined } }, 'object'],
    ['Map migrations', { ledger: { kind: 'postgres', migrations: new Map() } }, 'object'],
    ['sparse files array', { ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: sparseFiles } } }, 'non-string migration file'],
  ]) {
    assertManifestConnectionsError(input, { includes, label })
  }
})

test('parseManifestConnections distinguishes manifest validation from mapped address validation', () => {
  // Deployment-mapping address fields belong in mounted connection files, never in manifest.json.
  const mappedAddressInputs = [
    { ledger: { kind: 'postgres', host: 'mapped-host-placeholder', port: 1, database: 'mapped-db-placeholder' } },
    { ledger: { kind: 'postgres', database: 'mapped-db-placeholder' } },
    { ledger: { kind: 'postgres', credentialRef: 'mapped-credential-placeholder' } },
    { terminal: { kind: 'tcp', host: 'mapped-host-placeholder', port: 1 } },
  ]
  for (const input of mappedAddressInputs) {
    assertManifestConnectionsError(input, { includes: 'unexpected field', excludes: 'placeholder' })
  }

  // Postgres declarations with migrations (including empty files) remain in the kind map so
  // mountedConnections still requires and validates their mapped address and credential files.
  for (const files of sharedConnectionMigrations.missingMappingFiles) {
    const parsed = parseManifestConnections({
      ledger: {
        kind: 'postgres',
        migrations: { directory: 'migrations/ledger', files },
      },
      'unused-tcp': { kind: 'tcp' },
    })
    assert.equal(parsed.connections.get('ledger'), 'postgres')
    assert.equal(parsed.connections.get('unused-tcp'), 'tcp')
    assert.equal(parsed.migrations.has('ledger'), true)
    assert.deepEqual(
      parsed.migrationPaths,
      files.map(file => `migrations/ledger/${file}`),
    )
  }
})

test('parseManifestConnections hands retained bundle bytes directly to applyMigrations without re-validation drift', async () => {
  const parsed = parseManifestConnections({
    ledger: {
      kind: 'postgres',
      migrations: {
        directory: 'migrations/ledger',
        files: ['0000_bootstrap.sql', '0002_items.sql'],
      },
    },
  })
  const retained = new Map([
    ['migrations/ledger/0000_bootstrap.sql', Buffer.from('CREATE TABLE boot (id int);\n', 'utf8')],
    ['migrations/ledger/0002_items.sql', Buffer.from('CREATE TABLE items (id int);\n', 'utf8')],
  ])
  for (const path of parsed.migrationPaths) {
    assert.equal(retained.has(path), true)
  }
  const db = new FakePgDatabase()
  const result = await applyMigrations(
    db.connect(),
    parsed.migrations.get('ledger').files.map(({ name, path }) => ({ name, bytes: retained.get(path) })),
    { connection: 'ledger' },
  )
  assert.deepEqual(result, {
    applied: ['0000_bootstrap.sql', '0002_items.sql'],
    skipped: [],
  })
})

function decodeVectorFile(entry) {
  const hasUtf8 = Object.hasOwn(entry, 'contentUtf8')
  const hasHex = Object.hasOwn(entry, 'bytesHex')
  assert.notEqual(hasUtf8, hasHex, `vector file ${entry.name} must define exactly one of contentUtf8 or bytesHex`)
  const bytes = hasHex ? Buffer.from(entry.bytesHex, 'hex') : Buffer.from(entry.contentUtf8, 'utf8')
  return { name: entry.name, bytes }
}

function seedVectorDatabase(initialState) {
  const db = new FakePgDatabase()
  db.tableExists = initialState.tableExists
  for (const row of initialState.ledger) {
    db.ledger.set(row.version, {
      version: row.version,
      name: row.name,
      sha256: row.sha256,
      applied_at: '2026-12-14T00:00:00.000Z',
    })
  }
  return db
}

function ledgerSnapshot(db) {
  return [...db.ledger.values()]
    .sort((left, right) => left.version - right.version)
    .map(({ version, name, sha256: digest }) => ({ version, name, sha256: digest }))
}

function assertCreateTablePlacement(client, expected) {
  const createIndices = client.queries
    .map((query, index) => (/CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+public\.registry_migrations\b/iu.test(query.text) ? index : -1))
    .filter(index => index >= 0)
  if (!expected.ddlAttempted) {
    assert.equal(createIndices.length, 0, 'no ledger DDL may run when ddlAttempted is false')
    return
  }
  assert.equal(createIndices.length, 1, 'ledger CREATE TABLE must run at most once')
  const firstBegin = client.queries.findIndex(query => query.text.trim() === 'BEGIN')
  assert.ok(firstBegin >= 0 && createIndices[0] > firstBegin, 'ledger CREATE TABLE must run inside the first transaction')
  const firstTxEnd = client.queries.findIndex(
    (query, index) => index > firstBegin && (query.text.trim() === 'COMMIT' || query.text.trim() === 'ROLLBACK'),
  )
  assert.ok(firstTxEnd > createIndices[0], 'ledger CREATE TABLE must complete before the first transaction ends')
}

test('shared ledgerVectors cover the full migration state matrix for runner and host boundary', async () => {
  const vectors = sharedConnectionMigrations.ledgerVectors
  assert.ok(Array.isArray(vectors) && vectors.length >= 20)
  assert.equal(MIGRATION_ERROR_CODES.outOfOrder, 'migrations.out-of-order')

  const seenIds = new Set()
  let runnerCount = 0
  let hostCount = 0

  for (const vector of vectors) {
    assert.equal(seenIds.has(vector.id), false, `duplicate vector id: ${vector.id}`)
    seenIds.add(vector.id)

    if (vector.scope === 'host') {
      hostCount += 1
      assert.equal(vector.declaredMigrations, false, vector.id)
      assert.equal(vector.expected.outcome, 'host-skip', vector.id)
      assert.equal(vector.expected.connect, false, vector.id)
      assert.equal(vector.expected.lockAcquired, false, vector.id)
      assert.equal(vector.expected.ledgerRead, false, vector.id)
      assert.equal(vector.expected.startupLog, `Connection ${vector.connection}: no migrations declared.`, vector.id)
      assert.ok(Array.isArray(vector.expected.hostBoundaryNotes) && vector.expected.hostBoundaryNotes.length > 0, vector.id)

      // Host startup omits applyMigrations and opens no database connection when manifest.connections.<name> has no migrations key.
      const parsed = parseManifestConnections({ [vector.connection]: { kind: 'postgres' } })
      assert.equal(parsed.connections.get(vector.connection), 'postgres', vector.id)
      assert.equal(parsed.migrations.has(vector.connection), false, vector.id)
      assert.deepEqual(parsed.migrationPaths, [], vector.id)

      const db = seedVectorDatabase(vector.initialState)
      let connected = false
      const reported = []
      const summary = await runConnectionMigrations(parsed, new Map(), {
        connect() {
          connected = true
          return db.connect()
        },
        onSuccess: line => reported.push(line),
      })
      assert.equal(connected, false, vector.id)
      assert.deepEqual(reported, [vector.expected.startupLog], vector.id)
      assert.deepEqual(summary, [{
        connection: vector.connection,
        declared: false,
        applied: [],
        skipped: [],
        appliedCount: 0,
        highestVersion: null,
        message: vector.expected.startupLog,
      }], vector.id)
      assert.equal(db.tableExists, vector.expected.tableExists, vector.id)
      assert.deepEqual(ledgerSnapshot(db), vector.expected.finalLedger, vector.id)
      assert.equal(db.appliedSql.length, vector.expected.appliedSqlCount, vector.id)
      assert.equal(db.locks.size, 0, vector.id)
      continue
    }

    assert.equal(vector.scope, 'runner', vector.id)
    assert.equal(vector.declaredMigrations, true, vector.id)
    runnerCount += 1

    const db = seedVectorDatabase(vector.initialState)
    const files = vector.files.map(decodeVectorFile)
    let lockHolder = null
    let hooks = {}

    if (vector.fault?.kind === 'sql-error') {
      const targetEntry = files.find(entry => entry.name === vector.fault.file)
      assert.ok(targetEntry, `${vector.id}: fault.file must match a vector file`)
      const targetSql = targetEntry.bytes.toString('utf8')
      hooks = {
        beforeQuery({ text }) {
          if (text === targetSql) {
            const err = new Error('driver-internal-canary: syntax error near sensitive_column')
            err.code = '42601'
            throw err
          }
        },
      }
    } else if (vector.fault?.kind === 'lock-timeout') {
      lockHolder = db.connect()
      await lockHolder.query('SELECT pg_advisory_lock($1::integer, $2::integer)', [...MIGRATION_LOCK_KEY])
    } else {
      assert.equal(vector.fault, null, vector.id)
    }

    const client = db.connect(hooks)
    const options = {
      connection: vector.connection,
      ...(vector.fault?.kind === 'lock-timeout' ? { lockTimeoutMs: 15 } : {}),
    }

    try {
      if (vector.expected.outcome === 'ok') {
        const result = await applyMigrations(client, files, options)
        assert.deepEqual(
          result,
          { applied: vector.expected.applied, skipped: vector.expected.skipped },
          vector.id,
        )
        assert.equal(
          client.queries.some(q => q.text.trim() === 'COMMIT'),
          vector.expected.writesCommitted,
          vector.id,
        )
        if (!vector.expected.writesCommitted) {
          assert.equal(client.queries.some(q => q.text.trim() === 'BEGIN'), false, vector.id)
          assert.equal(client.queries.some(q => q.text.includes('INSERT INTO public.registry_migrations')), false, vector.id)
        }
      } else {
        assert.equal(vector.expected.outcome, 'error', vector.id)
        await assert.rejects(
          applyMigrations(client, files, options),
          error => {
            assert.ok(error instanceof MigrationError, vector.id)
            assert.equal(error.code, vector.expected.code, vector.id)
            assert.equal(error.connection, vector.connection, vector.id)
            assert.equal(error.file ?? null, vector.expected.file, vector.id)
            assert.equal(error.version ?? null, vector.expected.version, vector.id)
            assert.equal(error.cause, undefined, vector.id)
            for (const snippet of vector.expected.messageIncludes) {
              assert.ok(
                error.message.includes(snippet),
                `${vector.id}: expected "${error.message}" to include "${snippet}"`,
              )
            }
            const serialized = JSON.stringify({ message: error.message, ...error })
            for (const forbidden of vector.expected.messageExcludes) {
              assert.equal(
                serialized.includes(forbidden),
                false,
                `${vector.id}: expected "${serialized}" not to include "${forbidden}"`,
              )
            }
            return true
          },
          vector.id,
        )
        assert.equal(
          client.queries.some(q => q.text.trim() === 'COMMIT'),
          vector.expected.writesCommitted,
          vector.id,
        )
      }

      const checkedRegclass = client.queries.some(q => q.text.includes("to_regclass('public.registry_migrations')"))
      const readLedger = client.queries.some(q => q.text.includes('SELECT version, name, sha256 FROM public.registry_migrations'))
      if (vector.fault?.kind === 'lock-timeout') {
        assert.equal(checkedRegclass, false, vector.id)
        assert.equal(readLedger, false, vector.id)
      } else {
        assert.equal(checkedRegclass, true, vector.id)
        assert.equal(readLedger, vector.initialState.tableExists, vector.id)
      }

      assertCreateTablePlacement(client, vector.expected)
      if (vector.expected.outcome === 'ok') {
        assert.equal(vector.expected.createTableInFirstTx, vector.expected.ddlAttempted, vector.id)
      }
      assert.equal(db.tableExists, vector.expected.tableExists, vector.id)
      const regclass = (await db.connect().query("SELECT to_regclass('public.registry_migrations')")).rows[0].to_regclass
      assert.equal(regclass, vector.expected.tableExists ? 'public.registry_migrations' : null, vector.id)
      assert.deepEqual(ledgerSnapshot(db), vector.expected.finalLedger, vector.id)
      assert.equal(db.appliedSql.length, vector.expected.appliedSqlCount, vector.id)
    } finally {
      if (lockHolder) {
        await lockHolder.query('SELECT pg_advisory_unlock($1::integer, $2::integer) AS unlocked', [...MIGRATION_LOCK_KEY])
      }
    }

    assert.equal(db.locks.size, 0, vector.id)
  }

  assert.ok(runnerCount >= 20)
  assert.equal(hostCount, 1)
})

test('shared invalidLedgerVectors refuse malformed, out-of-range, and duplicate ledger rows without leaking values or writing', async () => {
  const vectors = sharedConnectionMigrations.invalidLedgerVectors
  assert.ok(Array.isArray(vectors) && vectors.length === 3)

  const seenIds = new Set()
  const appliedAt = '2026-12-14T00:00:00.000Z'

  for (const vector of vectors) {
    assert.equal(seenIds.has(vector.id), false, `duplicate vector id: ${vector.id}`)
    seenIds.add(vector.id)

    const db = new FakePgDatabase()
    db.tableExists = true
    // Fake SELECT reads [...this.db.ledger.values()], so keying by row index preserves raw duplicate versions for these refusal-only cases.
    for (const [index, row] of vector.ledger.entries()) {
      db.ledger.set(index, {
        version: row.version,
        name: row.name,
        sha256: row.sha256,
        applied_at: appliedAt,
      })
    }

    const client = db.connect()
    const files = vector.files.map(decodeVectorFile)
    await assert.rejects(
      applyMigrations(client, files, { connection: vector.connection }),
      error => {
        assert.ok(error instanceof MigrationError, vector.id)
        assert.equal(error.code, vector.expected.code, vector.id)
        assert.equal(error.code, MIGRATION_ERROR_CODES.failed, vector.id)
        assert.equal(error.message, vector.expected.message, vector.id)
        assert.equal(error.connection, vector.connection, vector.id)
        assert.equal(error.file, undefined, vector.id)
        assert.equal(error.version, undefined, vector.id)
        assert.equal(error.cause, undefined, vector.id)
        assert.deepEqual(error.cleanupFailures, [], vector.id)
        const serialized = JSON.stringify({ message: error.message, ...error })
        const forbiddenValues = [
          ...vector.expected.messageExcludes,
          appliedAt,
          ...vector.ledger.flatMap(row => [row.name, row.sha256]),
        ]
        for (const forbidden of forbiddenValues) {
          assert.equal(
            serialized.includes(forbidden),
            false,
            `${vector.id}: expected "${serialized}" not to include "${forbidden}"`,
          )
        }
        return true
      },
      vector.id,
    )

    assert.equal(client.queries.some(q => q.text.trim() === 'BEGIN'), false, vector.id)
    assert.equal(client.queries.some(q => q.text.trim() === 'COMMIT'), false, vector.id)
    assert.equal(client.queries.some(q => /CREATE\s+TABLE|INSERT\s+INTO/iu.test(q.text)), false, vector.id)
    assert.equal(db.tableExists, true, vector.id)
    assert.equal(db.appliedSql.length, 0, vector.id)
    assert.deepEqual(ledgerSnapshot(db), vector.ledger, vector.id)
    assert.equal(db.locks.size, 0, vector.id)
  }
})

test('formats out-of-order, changed, and missing recovery messages cleanly when connection option is omitted and when version is below lowest applied', async t => {
  const { db } = await appliedDatabase(t, [
    ['0002_second.sql', 'CREATE TABLE t2 (id int);\n'],
    ['0004_fourth.sql', 'CREATE TABLE t4 (id int);\n'],
  ], {})

  // Unapplied version below both lowest (0002) and highest (0004) applied versions.
  const lowerThanLowest = await localFixtures(t, [
    ['0001_early.sql', 'CREATE TABLE t1 (id int);\n'],
    ['0002_second.sql', 'CREATE TABLE t2 (id int);\n'],
    ['0004_fourth.sql', 'CREATE TABLE t4 (id int);\n'],
  ])
  await assertMigrationError(
    applyMigrations(db.connect(), lowerThanLowest),
    {
      code: 'migrations.out-of-order',
      file: '0001_early.sql',
      version: 1,
      match: [
        /^Migration 0001_early\.sql is not applied, but version 0004 already is\./u,
        /Renumber it above 0004, for example 0005_early\.sql\./u,
      ],
    },
  )

  // Missing applied file with connection omitted.
  const missingFirst = await localFixtures(t, [
    ['0004_fourth.sql', 'CREATE TABLE t4 (id int);\n'],
  ])
  await assertMigrationError(
    applyMigrations(db.connect(), missingFirst),
    {
      code: 'migrations.missing',
      file: '0002_second.sql',
      version: 2,
      match: [/^Migration 0002_second\.sql was applied to the database but is not in the bundle\. Restore the file exactly as applied\.$/u],
    },
  )

  // Renamed applied file with connection omitted.
  const renamedSecond = await localFixtures(t, [
    ['0002_renamed.sql', 'CREATE TABLE t2 (id int);\n'],
    ['0004_fourth.sql', 'CREATE TABLE t4 (id int);\n'],
  ])
  await assertMigrationError(
    applyMigrations(db.connect(), renamedSecond),
    {
      code: 'migrations.changed',
      file: '0002_second.sql',
      version: 2,
      match: [/^Version 0002 was applied as 0002_second\.sql but the bundle names it 0002_renamed\.sql\. Restore the applied name\.$/u],
    },
  )

  assert.equal(db.locks.size, 0)
})

test('out-of-order recovery suggests an unused version strictly above highest applied without colliding with pending bundle versions', async t => {
  const { db } = await appliedDatabase(t, [
    ['0003_old.sql', 'CREATE TABLE old_items (id int);\n'],
  ])

  // Same-suffix collision on 0004_fees.sql skips 0004 and suggests 0005_fees.sql.
  const sameSuffixCollision = await localFixtures(t, [
    ['0002_fees.sql', 'CREATE TABLE fees (id int);\n'],
    ['0003_old.sql', 'CREATE TABLE old_items (id int);\n'],
    ['0004_fees.sql', 'CREATE TABLE other_fees (id int);\n'],
  ])
  await assertMigrationError(
    applyMigrations(db.connect(), sameSuffixCollision, { connection: 'ledger' }),
    {
      code: 'migrations.out-of-order',
      file: '0002_fees.sql',
      version: 2,
      connection: 'ledger',
      match: /Renumber it above 0003, for example 0005_fees\.sql\.$/u,
      notMatch: /0004_fees\.sql/u,
    },
  )

  // Different-suffix collision on 0004_other.sql and 0005_extra.sql skips both and suggests 0006_fees.sql.
  const multiCollision = await localFixtures(t, [
    ['0002_fees.sql', 'CREATE TABLE fees (id int);\n'],
    ['0003_old.sql', 'CREATE TABLE old_items (id int);\n'],
    ['0004_other.sql', 'CREATE TABLE other (id int);\n'],
    ['0005_extra.sql', 'CREATE TABLE extra (id int);\n'],
  ])
  await assertMigrationError(
    applyMigrations(db.connect(), multiCollision, { connection: 'ledger' }),
    {
      code: 'migrations.out-of-order',
      file: '0002_fees.sql',
      version: 2,
      connection: 'ledger',
      match: /Renumber it above 0003, for example 0006_fees\.sql\.$/u,
      notMatch: /0004|0005/u,
    },
  )

  assert.equal(db.locks.size, 0)
})

function migrationBundle(spec, extraRetained = []) {
  const rawConnections = {}
  const retained = new Map()
  const dbs = new Map()
  for (const [name, entry] of Object.entries(spec)) {
    if (entry !== null && !Array.isArray(entry) && entry.kind === 'tcp') {
      rawConnections[name] = { kind: 'tcp' }
      continue
    }
    dbs.set(name, new FakePgDatabase())
    if (entry === null) {
      rawConnections[name] = { kind: 'postgres' }
      continue
    }
    rawConnections[name] = {
      kind: 'postgres',
      migrations: {
        directory: `migrations/${name}`,
        files: entry.map(([fileName]) => fileName),
      },
    }
    for (const [fileName, content] of entry) {
      const bytes = content instanceof Uint8Array ? content : Buffer.from(content, 'utf8')
      retained.set(`migrations/${name}/${fileName}`, bytes)
    }
  }
  for (const [path, value] of extraRetained) {
    retained.set(path, value)
  }
  return { parsed: parseManifestConnections(rawConnections), retained, dbs }
}

async function seedApplied(db, connection, entries) {
  const migrations = entries.map(([name, content]) => ({
    name,
    bytes: content instanceof Uint8Array ? content : Buffer.from(content, 'utf8'),
  }))
  await applyMigrations(db.connect(), migrations, { connection })
}

function createConnectionHarness(dbs, { hooks, onSuccess } = {}) {
  const connected = []
  const clients = []
  const clientsByName = new Map()
  const reported = []
  const cleanupEvents = []
  const options = {
    connect(name) {
      connected.push(name)
      const clientHooks = typeof hooks === 'function' ? hooks(name) : hooks
      const client = dbs.get(name).connect(clientHooks)
      clients.push(client)
      clientsByName.set(name, client)
      return client
    },
    onSuccess(line) {
      if (onSuccess) onSuccess(line, { clientsByName })
      reported.push(line)
    },
    onCleanupError: event => cleanupEvents.push(event),
  }
  return { connected, clients, clientsByName, reported, cleanupEvents, options }
}

test('runConnectionMigrations runs postgres connections in sorted order, skips undeclared and tcp, checks declared empty, and reports exact lines', async () => {
  const alphaBoot = Buffer.from('CREATE TABLE alpha_boot (id int);\n', 'utf8')
  const { parsed, retained, dbs } = migrationBundle(
    {
      zeta: [
        ['0002_second.sql', 'CREATE TABLE zeta_second (id int);\n'],
        ['0010_tenth.sql', 'CREATE TABLE zeta_tenth (id int);\n'],
      ],
      plain: null,
      mainframe: { kind: 'tcp' },
      'empty-fresh': [],
      'empty-ledger': [],
      alpha: [
        ['0000_bootstrap.sql', alphaBoot],
        ['0004_notes.sql', 'CREATE TABLE alpha_notes (id int);\n'],
      ],
      zero: [['0000_bootstrap.sql', 'CREATE TABLE zero_boot (id int);\n']],
    },
    [
      // Extra retained bundle entries are never read or executed.
      ['migrations/plain/0001_unused.sql', Buffer.from('CREATE TABLE never_plain (id int);\n', 'utf8')],
      ['migrations/alpha/9999_extra.sql', Buffer.from('CREATE TABLE never_extra (id int);\n', 'utf8')],
      ['functions/unrelated.mjs', 'not-a-uint8array-but-unused'],
    ],
  )

  // Seed alpha with 0000 already applied, empty-ledger with an empty ledger table,
  // and plain with existing ledger rows that must stay untouched without connecting.
  await seedApplied(dbs.get('alpha'), 'alpha', [['0000_bootstrap.sql', alphaBoot]])
  dbs.get('empty-ledger').tableExists = true
  await seedApplied(dbs.get('plain'), 'plain', [['0001_legacy.sql', 'CREATE TABLE legacy (id int);\n']])

  const first = createConnectionHarness(dbs, {
    onSuccess(line, { clientsByName }) {
      const match = /^Connection ([a-z0-9-]+):/u.exec(line)
      if (match && clientsByName.has(match[1])) {
        assert.equal(clientsByName.get(match[1]).ended, true, 'client must end before onSuccess runs')
      }
    },
  })
  const firstRun = await runConnectionMigrations(parsed, retained, {
    connect: async name => first.options.connect(name),
    onSuccess: first.options.onSuccess,
  })

  assert.deepEqual(first.connected, ['alpha', 'empty-fresh', 'empty-ledger', 'zero', 'zeta'])
  assert.equal(Object.isFrozen(firstRun), true)
  const expectedFirstLines = [
    'Connection alpha: migrations at version 0004, 1 applied now.',
    'Connection empty-fresh: migrations at version none, 0 applied now.',
    'Connection empty-ledger: migrations at version none, 0 applied now.',
    'Connection plain: no migrations declared.',
    'Connection zero: migrations at version 0000, 1 applied now.',
    'Connection zeta: migrations at version 0010, 2 applied now.',
  ]
  assert.deepEqual(first.reported, expectedFirstLines)
  assert.deepEqual(firstRun, [
    {
      connection: 'alpha',
      declared: true,
      applied: ['0004_notes.sql'],
      skipped: ['0000_bootstrap.sql'],
      appliedCount: 1,
      highestVersion: 4,
      message: expectedFirstLines[0],
    },
    {
      connection: 'empty-fresh',
      declared: true,
      applied: [],
      skipped: [],
      appliedCount: 0,
      highestVersion: null,
      message: expectedFirstLines[1],
    },
    {
      connection: 'empty-ledger',
      declared: true,
      applied: [],
      skipped: [],
      appliedCount: 0,
      highestVersion: null,
      message: expectedFirstLines[2],
    },
    {
      connection: 'plain',
      declared: false,
      applied: [],
      skipped: [],
      appliedCount: 0,
      highestVersion: null,
      message: expectedFirstLines[3],
    },
    {
      connection: 'zero',
      declared: true,
      applied: ['0000_bootstrap.sql'],
      skipped: [],
      appliedCount: 1,
      highestVersion: 0,
      message: expectedFirstLines[4],
    },
    {
      connection: 'zeta',
      declared: true,
      applied: ['0002_second.sql', '0010_tenth.sql'],
      skipped: [],
      appliedCount: 2,
      highestVersion: 10,
      message: expectedFirstLines[5],
    },
  ])

  for (const [name, client] of first.clientsByName) {
    assert.equal(client.endCount, 1, name)
    assert.equal(client.ended, true, name)
    assert.equal(dbs.get(name).locks.size, 0, name)
  }
  assert.equal(dbs.get('empty-fresh').tableExists, false)
  assert.equal(
    (await dbs.get('empty-fresh').connect().query("SELECT to_regclass('public.registry_migrations')")).rows[0].to_regclass,
    null,
  )
  assert.equal(
    first.clientsByName.get('empty-fresh').queries.some(q => q.text.includes("to_regclass('public.registry_migrations')")),
    true,
  )
  assert.equal(
    first.clientsByName.get('empty-ledger').queries.some(q => q.text.includes('SELECT version, name, sha256')),
    true,
  )
  assert.deepEqual([...dbs.get('plain').ledger.keys()], [1])
  assert.equal(dbs.get('alpha').appliedSql.length, 2)
  assert.equal(dbs.get('zero').appliedSql.length, 1)
  assert.equal(dbs.get('zeta').appliedSql.length, 2)

  // Repeat start applies nothing and uses default console.log reporter cleanly.
  const second = createConnectionHarness(dbs)
  let secondRun
  const defaultLogged = await captureConsoleLog(async () => {
    secondRun = await runConnectionMigrations(parsed, retained, { connect: second.options.connect })
  })
  assert.deepEqual(second.connected, ['alpha', 'empty-fresh', 'empty-ledger', 'zero', 'zeta'])
  assert.deepEqual(defaultLogged, [
    'Connection alpha: migrations at version 0004, 0 applied now.',
    'Connection empty-fresh: migrations at version none, 0 applied now.',
    'Connection empty-ledger: migrations at version none, 0 applied now.',
    'Connection plain: no migrations declared.',
    'Connection zero: migrations at version 0000, 0 applied now.',
    'Connection zeta: migrations at version 0010, 0 applied now.',
  ])
  assert.deepEqual(secondRun.map(entry => entry.appliedCount), [0, 0, 0, 0, 0, 0])

  // Empty or tcp-only manifests do not connect and emit no lines.
  for (const manifest of [undefined, {}, { mainframe: { kind: 'tcp' } }]) {
    const emptyHarness = createConnectionHarness(new Map())
    const emptyResult = await runConnectionMigrations(parseManifestConnections(manifest), new Map(), {
      connect: emptyHarness.options.connect,
      onSuccess: emptyHarness.options.onSuccess,
    })
    assert.deepEqual(emptyHarness.connected, [])
    assert.deepEqual(emptyHarness.reported, [])
    assert.deepEqual(emptyResult, [])
    assert.equal(Object.isFrozen(emptyResult), true)
  }
})

test('runConnectionMigrations refuses declared empty folder with ledger rows, ends client, emits no success, and stops before later connections', async () => {
  const { parsed, retained, dbs } = migrationBundle({
    alpha: [],
    beta: [['0001_init.sql', 'CREATE TABLE beta_items (id int);\n']],
    gamma: null,
  })
  await seedApplied(dbs.get('alpha'), 'alpha', [
    ['0001_people.sql', 'CREATE TABLE people (id int);\n'],
    ['0002_fees.sql', 'CREATE TABLE fees (id int);\n'],
  ])

  const harness = createConnectionHarness(dbs)
  await assertMigrationError(
    runConnectionMigrations(parsed, retained, harness.options),
    {
      code: MIGRATION_ERROR_CODES.missing,
      connection: 'alpha',
      file: '0001_people.sql',
      version: 1,
      cleanupFailures: [],
      match: /Connection alpha: migration 0001_people\.sql was applied to the database but is not in the bundle\./u,
    },
  )

  assert.deepEqual(harness.connected, ['alpha'])
  assert.equal(harness.clients.length, 1)
  assert.equal(harness.clients[0].endCount, 1)
  assert.equal(harness.clients[0].ended, true)
  assert.deepEqual(harness.reported, [])
  assert.equal(dbs.get('alpha').locks.size, 0)
  assert.equal(dbs.get('beta').tableExists, false)
})

test('runConnectionMigrations stops on first failure, preserves typed refusals, wraps raw connect failures safely, and ends every acquired client', async () => {
  // 1. Mid-sequence runner refusal stops before later declared and undeclared connections.
  {
    const initSql = 'CREATE TABLE t1 (id int);\n'
    const laterSql = 'CREATE TABLE t3 (id int);\n'
    const { parsed, retained, dbs } = migrationBundle({
      'a-plain': null,
      'b-ok': [['0001_init.sql', initSql]],
      'c-fail': [
        ['0001_init.sql', initSql],
        ['0002_gap.sql', 'CREATE TABLE t2 (id int);\n'],
        ['0003_later.sql', laterSql],
      ],
      'd-later': [['0001_init.sql', initSql]],
      'e-plain': null,
    })
    await seedApplied(dbs.get('c-fail'), 'c-fail', [
      ['0001_init.sql', initSql],
      ['0003_later.sql', laterSql],
    ])

    const harness = createConnectionHarness(dbs)
    await assertMigrationError(
      runConnectionMigrations(parsed, retained, harness.options),
      {
        code: MIGRATION_ERROR_CODES.outOfOrder,
        connection: 'c-fail',
        file: '0002_gap.sql',
        version: 2,
        cleanupFailures: [],
        match: /Connection c-fail: migration 0002_gap\.sql is not applied, but version 0003 already is\./u,
      },
    )

    assert.deepEqual(harness.connected, ['b-ok', 'c-fail'])
    assert.equal(harness.clients.length, 2)
    for (const client of harness.clients) {
      assert.equal(client.endCount, 1)
      assert.equal(client.ended, true)
    }
    assert.deepEqual(harness.reported, [
      'Connection a-plain: no migrations declared.',
      'Connection b-ok: migrations at version 0001, 1 applied now.',
    ])
    assert.equal(dbs.get('c-fail').locks.size, 0)
    assert.equal(dbs.get('d-later').tableExists, false)
  }

  const alphaAndBeta = () => migrationBundle({
    alpha: [['0001_init.sql', 'SELECT 1;\n']],
    beta: null,
  })

  // 2. lockTimeoutMs forwards to applyMigrations, preserves migrations.locked, ends client, and stops before later connections.
  {
    const { parsed, retained, dbs } = alphaAndBeta()
    const alphaDb = dbs.get('alpha')
    const lockHolder = alphaDb.connect()
    await lockHolder.query('SELECT pg_advisory_lock($1::integer, $2::integer)', [...MIGRATION_LOCK_KEY])
    const harness = createConnectionHarness(dbs)
    try {
      await assertMigrationError(
        runConnectionMigrations(parsed, retained, { ...harness.options, lockTimeoutMs: 15 }),
        {
          code: MIGRATION_ERROR_CODES.locked,
          connection: 'alpha',
          cleanupFailures: [],
          match: /15ms/u,
        },
      )
    } finally {
      await lockHolder.query('SELECT pg_advisory_unlock($1::integer, $2::integer) AS unlocked', [...MIGRATION_LOCK_KEY])
    }
    assert.equal(harness.clients.length, 1)
    assert.equal(harness.clients[0].endCount, 1)
    assert.equal(harness.clients[0].ended, true)
    assert.deepEqual(harness.reported, [])
    assert.equal(alphaDb.locks.size, 0)
  }

  // 3. Typed MigrationError from connect callback is preserved verbatim without leaking or emitting success.
  {
    const { parsed, retained } = alphaAndBeta()
    const typedRefusal = new MigrationError(
      'migrations.untrusted-certificate',
      'Connection alpha: certificate verification refused.',
      { connection: 'alpha' },
    )
    const reported = []
    await assert.rejects(
      runConnectionMigrations(parsed, retained, {
        async connect() {
          throw typedRefusal
        },
        onSuccess: line => reported.push(line),
      }),
      error => {
        assert.equal(error, typedRefusal)
        return true
      },
    )
    assert.deepEqual(reported, [])
  }

  // 4. Raw untyped error from connect callback is wrapped safely into migrations.failed without leaking raw text.
  {
    const { parsed, retained } = alphaAndBeta()
    const reported = []
    await assertMigrationError(
      runConnectionMigrations(parsed, retained, {
        connect() {
          throw new Error('raw-connect-secret-canary password authentication failed')
        },
        onSuccess: line => reported.push(line),
      }),
      {
        code: MIGRATION_ERROR_CODES.failed,
        connection: 'alpha',
        cleanupFailures: [],
        match: /alpha/u,
        notMatch: /raw-connect-secret-canary|password/iu,
      },
    )
    assert.deepEqual(reported, [])
  }
})

test('runConnectionMigrations handles client.end() failures visibly without leaking raw errors, masking typed refusals, or reporting success', async () => {
  const initSql = 'CREATE TABLE t1 (id int);\n'
  const twoConnectionBundle = () => migrationBundle({
    alpha: [['0001_init.sql', initSql]],
    beta: [['0001_init.sql', initSql]],
  })
  const failClose = label => ({
    beforeEnd() {
      throw new Error(`raw-close-secret-canary ${label}`)
    },
  })

  // 1. client.end() fails after applyMigrations succeeds: fails visibly, emits no success line, stops before beta.
  {
    const { parsed, retained, dbs } = twoConnectionBundle()
    const harness = createConnectionHarness(dbs, { hooks: failClose('after success') })
    await assertMigrationError(
      runConnectionMigrations(parsed, retained, harness.options),
      {
        code: MIGRATION_ERROR_CODES.failed,
        connection: 'alpha',
        cleanupFailures: ['close'],
        match: /cleanup/iu,
        notMatch: /raw-close-secret-canary/iu,
      },
    )
    assert.deepEqual(harness.connected, ['alpha'])
    assert.deepEqual(harness.reported, [])
    assert.deepEqual(harness.cleanupEvents, [{ step: 'close', connection: 'alpha' }])
    assert.equal(dbs.get('beta').tableExists, false)
  }

  // 2. migrations.changed is preserved when client.end() also fails.
  {
    const { parsed, retained, dbs } = twoConnectionBundle()
    await seedApplied(dbs.get('alpha'), 'alpha', [['0001_init.sql', 'CREATE TABLE t1 (id bigint);\n']])
    const harness = createConnectionHarness(dbs, { hooks: failClose('after changed') })
    await assertMigrationError(
      runConnectionMigrations(parsed, retained, harness.options),
      {
        code: MIGRATION_ERROR_CODES.changed,
        connection: 'alpha',
        file: '0001_init.sql',
        version: 1,
        cleanupFailures: ['close'],
        notMatch: /raw-close-secret-canary/iu,
      },
    )
    assert.deepEqual(harness.reported, [])
    assert.deepEqual(harness.cleanupEvents, [{ step: 'close', connection: 'alpha' }])
  }

  // 3. Rollback, unlock, and close failures are all recorded while preserving original migrations.failed.
  {
    const { parsed, retained, dbs } = twoConnectionBundle()
    const harness = createConnectionHarness(dbs, {
      hooks: {
        beforeQuery({ text }) {
          if (text.includes('CREATE TABLE t1')) throw new Error('raw-sql-secret-canary')
          if (text.trim() === 'ROLLBACK') throw new Error('raw-rollback-secret-canary')
          if (text.includes('pg_advisory_unlock')) throw new Error('raw-unlock-secret-canary')
        },
        ...failClose('after rollback'),
      },
    })
    await assertMigrationError(
      runConnectionMigrations(parsed, retained, harness.options),
      {
        code: MIGRATION_ERROR_CODES.failed,
        connection: 'alpha',
        file: '0001_init.sql',
        version: 1,
        cleanupFailures: ['rollback', 'unlock', 'close'],
        notMatch: /raw-sql-secret|raw-rollback-secret|raw-unlock-secret|raw-close-secret/iu,
      },
    )
    assert.deepEqual(harness.reported, [])
    assert.deepEqual(harness.cleanupEvents, [
      { step: 'rollback', connection: 'alpha', file: '0001_init.sql', version: 1 },
      { step: 'unlock', connection: 'alpha' },
      { step: 'close', connection: 'alpha' },
    ])
  }

  // 4. Default console.error reporter and throwing onCleanupError fallback stay value-free on close failure.
  {
    const { parsed: single, retained } = migrationBundle({
      alpha: [['0001_init.sql', initSql]],
    })
    const makeFailingClose = () => new FakePgDatabase().connect(failClose('reporter'))
    const failOnSuccess = () => {
      assert.fail('onSuccess must not run when client.end() fails')
    }

    const defaultLogged = await captureConsoleError(() =>
      assertMigrationError(
        runConnectionMigrations(single, retained, {
          connect: makeFailingClose,
          onSuccess: failOnSuccess,
        }),
        {
          code: MIGRATION_ERROR_CODES.failed,
          connection: 'alpha',
          cleanupFailures: ['close'],
          notMatch: /raw-close-secret-canary/iu,
        },
      ),
    )
    assert.equal(defaultLogged.length, 1)
    assert.match(defaultLogged[0], /close/u)
    assert.match(defaultLogged[0], /alpha/u)
    assert.doesNotMatch(defaultLogged[0], /raw-close-secret-canary/iu)

    const fallbackLogged = await captureConsoleError(() =>
      assertMigrationError(
        runConnectionMigrations(single, retained, {
          connect: makeFailingClose,
          onSuccess: failOnSuccess,
          onCleanupError() {
            throw new Error('reporter-close-secret-canary')
          },
        }),
        {
          code: MIGRATION_ERROR_CODES.failed,
          connection: 'alpha',
          cleanupFailures: ['close'],
          notMatch: /raw-close-secret-canary|reporter-close-secret-canary/iu,
        },
      ),
    )
    assert.equal(fallbackLogged.length, 1)
    assert.match(fallbackLogged[0], /close/u)
    assert.match(fallbackLogged[0], /reporter/u)
    assert.doesNotMatch(fallbackLogged[0], /raw-close-secret-canary|reporter-close-secret-canary/iu)
  }
})

test('runConnectionMigrations validates manifest, needed bundle bytes, and options before any I/O and snapshots bytes synchronously', async t => {
  const alphaBytes = Buffer.from('CREATE TABLE alpha_t (id int);\n', 'utf8')
  const { parsed, retained: completeRetained } = migrationBundle({
    plain: null,
    alpha: [['0001_init.sql', alphaBytes]],
    zeta: [['0001_init.sql', 'CREATE TABLE zeta_t (id int);\n']],
  })

  let connectCalls = 0
  const reported = []
  const noIoOptions = {
    connect() {
      connectCalls += 1
      return new FakePgDatabase().connect()
    },
    onSuccess: line => reported.push(line),
  }

  const invalidCalls = [
    ['missing needed bytes for later connection', parsed, new Map([['migrations/alpha/0001_init.sql', alphaBytes]]), noIoOptions],
    [
      'non-Uint8Array bytes for needed path',
      parsed,
      new Map([
        ['migrations/alpha/0001_init.sql', alphaBytes],
        ['migrations/zeta/0001_init.sql', 'CREATE TABLE zeta_t (id int);\n'],
      ]),
      noIoOptions,
    ],
    ['null manifestConnections', null, completeRetained, noIoOptions],
    ['invalid connection kind', { connections: new Map([['bad', 'udp']]), migrations: new Map() }, completeRetained, noIoOptions],
    [
      'migrations attached to tcp connection',
      {
        connections: new Map([['mainframe', 'tcp']]),
        migrations: new Map([['mainframe', { directory: 'migrations/mainframe', files: [] }]]),
      },
      new Map(),
      noIoOptions,
    ],
    [
      'mismatched migrationPaths',
      {
        connections: parsed.connections,
        migrations: parsed.migrations,
        migrationPaths: ['migrations/alpha/0001_init.sql'],
      },
      completeRetained,
      noIoOptions,
    ],
    ['non-Map migrationBytes', parsed, {}, noIoOptions],
    ['null options', parsed, completeRetained, null],
    ['missing connect callback', parsed, completeRetained, {}],
    ['invalid onSuccess', parsed, completeRetained, { ...noIoOptions, onSuccess: 'not-a-function' }],
    ['invalid lockTimeoutMs', parsed, completeRetained, { ...noIoOptions, lockTimeoutMs: 0 }],
    ['invalid onCleanupError', parsed, completeRetained, { ...noIoOptions, onCleanupError: null }],
  ]
  for (const [label, manifestArg, bytesArg, optionsArg] of invalidCalls) {
    await assert.rejects(runConnectionMigrations(manifestArg, bytesArg, optionsArg), TypeError, label)
  }
  assert.equal(connectCalls, 0)
  assert.deepEqual(reported, [])

  // Invalid client returned from connect fails without running SQL; if end() exists it is still called.
  {
    const { parsed: single } = migrationBundle({
      alpha: [['0001_init.sql', alphaBytes]],
    })
    let endedInvalid = false
    await assert.rejects(
      runConnectionMigrations(single, completeRetained, {
        connect: () => ({
          async end() {
            endedInvalid = true
          },
        }),
        onSuccess: line => reported.push(line),
      }),
      TypeError,
    )
    assert.equal(endedInvalid, true)

    let queriedUnclosable = false
    await assert.rejects(
      runConnectionMigrations(single, completeRetained, {
        connect: () => ({
          async query() {
            queriedUnclosable = true
            return { rows: [] }
          },
        }),
        onSuccess: line => reported.push(line),
      }),
      TypeError,
    )
    assert.equal(queriedUnclosable, false)
    assert.deepEqual(reported, [])
  }

  // Synchronous byte snapshotting isolates later connections from map or buffer mutations during earlier async I/O,
  // prepares and hashes each declared file once, and never trusts caller-supplied digests.
  {
    const mutableAlpha = Buffer.from('SELECT 101;\n', 'utf8')
    const mutableZeta = Buffer.from('SELECT 202;\n', 'utf8')
    const expectedAlphaDigest = sha256(mutableAlpha)
    const expectedZetaDigest = sha256(mutableZeta)
    const { parsed: mutableParsed, retained: mutableMap, dbs } = migrationBundle({
      plain: null,
      alpha: [['0001_init.sql', mutableAlpha]],
      zeta: [['0001_init.sql', mutableZeta]],
    })

    const hashProto = Object.getPrototypeOf(createHash('sha256'))
    const digestSpy = t.mock.method(hashProto, 'digest')
    let mutated = false
    const summary = await runConnectionMigrations(mutableParsed, mutableMap, {
      async connect(name) {
        if (!mutated) {
          mutated = true
          mutableAlpha.write('SELECT 999;\n', 'utf8')
          mutableZeta.write('SELECT 888;\n', 'utf8')
          mutableMap.delete('migrations/zeta/0001_init.sql')
          mutableMap.set('migrations/alpha/0001_init.sql', Buffer.from('SELECT 777;\n', 'utf8'))
        }
        return dbs.get(name).connect()
      },
      onSuccess() {},
    })
    assert.equal(digestSpy.mock.callCount(), 2, 'each declared migration file must be hashed once')
    assert.equal(mutated, true)
    assert.equal(summary.length, 3)
    assert.deepEqual(dbs.get('alpha').appliedSql, ['SELECT 101;\n'])
    assert.equal(dbs.get('alpha').ledger.get(1).sha256, expectedAlphaDigest)
    assert.deepEqual(dbs.get('zeta').appliedSql, ['SELECT 202;\n'])
    assert.equal(dbs.get('zeta').ledger.get(1).sha256, expectedZetaDigest)

    // Caller-supplied sha256 fields are ignored on both entry points.
    const singleBytes = Buffer.from('SELECT 303;\n', 'utf8')
    const singleDb = new FakePgDatabase()
    await applyMigrations(
      singleDb.connect(),
      [{ name: '0001_single.sql', bytes: singleBytes, sha256: '0'.repeat(64) }],
      { connection: 'alpha' },
    )
    assert.equal(singleDb.ledger.get(1).sha256, sha256(singleBytes))

    const forgedManifest = {
      connections: new Map([['alpha', 'postgres']]),
      migrations: new Map([
        [
          'alpha',
          {
            directory: 'migrations/alpha',
            files: [{ version: 1, name: '0001_forged.sql', path: 'migrations/alpha/0001_forged.sql', sha256: '0'.repeat(64) }],
          },
        ],
      ]),
      migrationPaths: ['migrations/alpha/0001_forged.sql'],
    }
    const forgedDb = new FakePgDatabase()
    await runConnectionMigrations(
      forgedManifest,
      new Map([['migrations/alpha/0001_forged.sql', singleBytes]]),
      { connect: () => forgedDb.connect(), onSuccess() {} },
    )
    assert.equal(forgedDb.ledger.get(1).sha256, sha256(singleBytes))
  }
})

// Each case is [SQL, the transaction control statement found or null].
const transactionControlCases = [
  ['BEGIN;\nCREATE TABLE t (id int);\nCOMMIT;\n', 'BEGIN'],
  ['begin transaction isolation level serializable;', 'BEGIN'],
  ['START TRANSACTION;', 'START TRANSACTION'],
  ['CREATE TABLE t (id int);\nCOMMIT;\nSELECT missing_column FROM t;\n', 'COMMIT'],
  ['CREATE TABLE t (id int); END;', 'END'],
  ['ROLLBACK', 'ROLLBACK'],
  ['ABORT;', 'ABORT'],
  ['SAVEPOINT before_seed;', 'SAVEPOINT'],
  ['RELEASE SAVEPOINT before_seed;', 'RELEASE'],
  ["PREPARE TRANSACTION 'seed';", 'PREPARE TRANSACTION'],
  ["COMMIT PREPARED 'seed';", 'COMMIT PREPARED'],
  ["ROLLBACK PREPARED 'seed';", 'ROLLBACK PREPARED'],
  ['/* lead */ -- note\n  commit ;', 'COMMIT'],
  ['SELECT 1;;COMMIT', 'COMMIT'],
  ["SELECT 'a'';' ; COMMIT", 'COMMIT'],
  ['SELECT $$;$$; commit;', 'COMMIT'],
  ['', null],
  ['-- BEGIN;\nCREATE TABLE t (id int);\n', null],
  ['/* COMMIT; /* nested */ ROLLBACK; */ SELECT 1;', null],
  ["INSERT INTO notes VALUES ('COMMIT; BEGIN');", null],
  ["INSERT INTO notes VALUES (E'it\\'s; COMMIT');", null],
  ['CREATE TABLE "commit" (id int); SELECT * FROM "x"";commit";', null],
  ['CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; COMMIT; END $$;', null],
  ["DO $body$ BEGIN RAISE NOTICE 'x;'; END $body$;", null],
  ['CREATE FUNCTION g() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT CASE WHEN true THEN 1 END; SELECT 2; END;', null],
  ['PREPARE q AS SELECT 1; EXECUTE q; DEALLOCATE q;', null],
  ['CREATE TABLE t (begin_at date, commit_id int, "end" int);', null],
  ['SELECT a$b$c FROM t; COMMENT ON TABLE t IS $x$ COMMIT; $x$;', null],
]

test('transaction control is found only as a statement, never in comments, strings, identifiers or bodies', () => {
  for (const [sql, expected] of transactionControlCases) {
    assert.equal(transactionControlStatement(sql), expected, JSON.stringify(sql))
  }
})

test('a pending file with its own transaction control is refused before any pending file runs', async t => {
  const { db } = await appliedDatabase(t, [['0001_init.sql', 'CREATE TABLE items (id int);\n']])
  const migrations = await localFixtures(t, [
    ['0001_init.sql', 'CREATE TABLE items (id int);\n'],
    ['0002_seed.sql', "INSERT INTO items VALUES (1);\n"],
    ['0003_wrapped.sql', 'BEGIN;\nINSERT INTO items VALUES (2);\nCOMMIT;\n'],
  ])
  const client = db.connect()
  await assertMigrationError(applyMigrations(client, migrations, { connection: 'ledger' }), {
    code: 'migrations.failed',
    file: '0003_wrapped.sql',
    version: 3,
    connection: 'ledger',
    match: [
      /^Migration 0003_wrapped\.sql for connection ledger contains BEGIN\./u,
      /runs each file in one transaction it opens and commits/u,
    ],
  })
  assert.deepEqual([...db.ledger.keys()], [1])
  assert.equal(client.queries.some(q => q.text.includes('INSERT INTO items')), false)
  assert.equal(db.locks.size, 0)
})

test('an applied file with transaction control is verified, not run, so a later file still applies', async t => {
  const legacy = 'BEGIN;\nCREATE TABLE items (id int);\nCOMMIT;\n'
  const db = new FakePgDatabase()
  db.tableExists = true
  db.ledger.set(1, { version: 1, name: '0001_legacy.sql', sha256: sha256(Buffer.from(legacy)) })
  const migrations = await localFixtures(t, [['0001_legacy.sql', legacy], ['0002_more.sql', 'CREATE TABLE more (id int);\n']])
  assert.deepEqual(await applyMigrations(db.connect(), migrations, { connection: 'ledger' }),
    { applied: ['0002_more.sql'], skipped: ['0001_legacy.sql'] })
})

// Live cases against a disposable PostgreSQL server: each creates its own database and drops it.
// REGISTRY_MIGRATIONS_TEST_DATABASE_URL names a role that may create databases.
const liveUrl = process.env.REGISTRY_MIGRATIONS_TEST_DATABASE_URL
const live = liveUrl ? false : 'REGISTRY_MIGRATIONS_TEST_DATABASE_URL names no disposable PostgreSQL server'

async function liveDatabase(t) {
  const name = 'migrations_' + createHash('sha256').update(String(Math.random()) + Date.now()).digest('hex').slice(0, 16)
  const admin = new pg.Client({ connectionString: liveUrl })
  await admin.connect()
  await admin.query(`CREATE DATABASE ${name}`)
  t.after(async () => {
    await admin.query(`DROP DATABASE ${name} WITH (FORCE)`)
    await admin.end()
  })
  const url = new URL(liveUrl)
  url.pathname = '/' + name
  const connect = async () => {
    const client = new pg.Client({ connectionString: url.href })
    await client.connect()
    return client
  }
  // The schema and the migration history, read together.
  const state = async () => {
    const client = await connect()
    try {
      const { rows: tables } = await client.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name")
      const { rows: [{ ledger }] } = await client.query("SELECT to_regclass('public.registry_migrations') IS NOT NULL AS ledger")
      const history = ledger
        ? (await client.query('SELECT version, name FROM public.registry_migrations ORDER BY version')).rows
        : null
      const items = tables.some(table => table.table_name === 'items')
        ? (await client.query('SELECT id FROM public.items ORDER BY id')).rows.map(row => row.id)
        : null
      return { tables: tables.map(table => table.table_name), history, items }
    } finally {
      await client.end()
    }
  }
  const apply = async migrations => {
    const client = await connect()
    try {
      return await applyMigrations(client, migrations, { connection: 'ledger' })
    } finally {
      await client.end()
    }
  }
  const query = async (text, values) => {
    const client = await connect()
    try {
      return await client.query(text, values)
    } finally {
      await client.end()
    }
  }
  return { state, apply, query }
}

test('live: a file with its own COMMIT before a failing statement is refused and changes neither schema nor history', { skip: live }, async t => {
  const db = await liveDatabase(t)
  const first = await localFixtures(t, [['0001_init.sql', 'CREATE TABLE items (id int);\n']])
  await db.apply(first)
  const before = await db.state()
  assert.deepEqual(before, { tables: ['items', 'registry_migrations'], history: [{ version: 1, name: '0001_init.sql' }], items: [] })

  const migrations = await localFixtures(t, [
    ['0001_init.sql', 'CREATE TABLE items (id int);\n'],
    ['0002_committed.sql', 'INSERT INTO items VALUES (1);\nCREATE TABLE partial (id int);\nCOMMIT;\nSELECT missing_column FROM items;\n'],
  ])
  for (const attempt of ['first', 'retry']) {
    await assertMigrationError(db.apply(migrations), {
      code: 'migrations.failed', file: '0002_committed.sql', match: /contains COMMIT/u,
    })
    assert.deepEqual(await db.state(), before, attempt)
  }
})

test('live: a file that fails mid-way leaves schema and history unchanged, and a retry fails the same way', { skip: live }, async t => {
  const db = await liveDatabase(t)
  const migrations = await localFixtures(t, [
    ['0001_init.sql', 'CREATE TABLE items (id int);\n'],
    ['0002_half.sql', 'INSERT INTO items VALUES (1);\nCREATE TABLE half (id int);\nSELECT missing_column FROM items;\nINSERT INTO items VALUES (2);\n'],
  ])
  const outcomes = []
  for (const attempt of ['first', 'retry']) {
    await assertMigrationError(db.apply(migrations), {
      code: 'migrations.failed', file: '0002_half.sql', version: 2, match: /^Migration 0002_half\.sql for connection ledger failed\.$/u,
    })
    outcomes.push(await db.state())
  }
  const expected = { tables: ['items', 'registry_migrations'], history: [{ version: 1, name: '0001_init.sql' }], items: [] }
  assert.deepEqual(outcomes, [expected, expected])
})

// The recovery the README documents for an applied file the preview build now refuses: remove only
// its transaction statements, then record the edited file's digest in its ledger row.
test('live: an applied file edited to drop its transaction statements is refused until its ledger row records the new digest', { skip: live }, async t => {
  const db = await liveDatabase(t)
  const wrapped = 'BEGIN;\nCREATE TABLE items (id int);\nCOMMIT;\n'
  const edited = 'CREATE TABLE items (id int);\n'
  // An earlier release applied the wrapped file: its table exists and its ledger row records the
  // wrapped file's digest.
  await db.apply(await localFixtures(t, [['0001_init.sql', edited]]))
  await db.query('UPDATE public.registry_migrations SET sha256 = $1 WHERE version = 1',
    [createHash('sha256').update(wrapped).digest('hex')])
  const before = await db.state()
  assert.deepEqual(before, { tables: ['items', 'registry_migrations'], history: [{ version: 1, name: '0001_init.sql' }], items: [] })

  const migrations = await localFixtures(t, [
    ['0001_init.sql', edited],
    ['0002_seed.sql', 'INSERT INTO items VALUES (1);\n'],
  ])
  await assertMigrationError(db.apply(migrations), { code: 'migrations.changed', file: '0001_init.sql', version: 1 })
  assert.deepEqual(await db.state(), before)

  // The documented statement, with the digest sha256sum prints for the edited file.
  const digest = createHash('sha256').update(migrations[0].bytes).digest('hex')
  await db.query(`UPDATE public.registry_migrations SET sha256 = '${digest}' WHERE version = 1;`)
  await db.apply(migrations)
  assert.deepEqual(await db.state(), {
    tables: ['items', 'registry_migrations'],
    history: [{ version: 1, name: '0001_init.sql' }, { version: 2, name: '0002_seed.sql' }],
    items: [1],
  })
})
