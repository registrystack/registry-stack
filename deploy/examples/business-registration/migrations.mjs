import { createHash } from 'node:crypto'

export const DEFAULT_LOCK_TIMEOUT_MS = 60_000
const MAX_LOCK_TIMEOUT_MS = 2_147_483_647

export const MIGRATION_ERROR_CODES = Object.freeze({
  locked: 'migrations.locked',
  missing: 'migrations.missing',
  changed: 'migrations.changed',
  outOfOrder: 'migrations.out-of-order',
  failed: 'migrations.failed',
})

// Domain-separated 64-bit advisory lock key (two signed 32-bit integers) derived from
// 'registry-functions:migrations'. PostgreSQL scopes advisory locks to the current database.
const lockKeyDigest = createHash('sha256').update('registry-functions:migrations').digest()
export const MIGRATION_LOCK_KEY = Object.freeze([
  lockKeyDigest.readInt32BE(0),
  lockKeyDigest.readInt32BE(4),
])

const connectionNamePattern = /^[a-z](?:[a-z0-9-]{0,28}[a-z0-9])?$/u
const migrationFileNamePattern = /^([0-9]{4})_[a-z0-9_-]+\.sql$/u
const digestHexPattern = /^[0-9a-f]{64}$/u
const pgLockNotAvailable = '55P03'
const utf8Decoder = new TextDecoder('utf-8', { fatal: true })

const isPlainObject = value =>
  value !== null
  && typeof value === 'object'
  && !Array.isArray(value)
  && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)

const isValidConnectionName = name => typeof name === 'string' && connectionNamePattern.test(name)

const isValidLockTimeoutMs = value =>
  Number.isSafeInteger(value) && value >= 1 && value <= MAX_LOCK_TIMEOUT_MS

function parseMigrationFileName(fileName) {
  const match = typeof fileName === 'string' ? migrationFileNamePattern.exec(fileName) : null
  return match ? { prefix: match[1], version: Number.parseInt(match[1], 10) } : null
}

const MAX_MIGRATION_VERSION = 9999
const SET_LOCK_TIMEOUT_SQL = "SELECT set_config('lock_timeout', $1, false)"
const RESET_LOCK_TIMEOUT_SQL = 'RESET lock_timeout'
const ADVISORY_LOCK_SQL = 'SELECT pg_advisory_lock($1::integer, $2::integer)'
const ADVISORY_UNLOCK_SQL = 'SELECT pg_advisory_unlock($1::integer, $2::integer) AS unlocked'
const CHECK_LEDGER_SQL = "SELECT to_regclass('public.registry_migrations') IS NOT NULL AS exists"
const ENSURE_LEDGER_SQL = [
  'CREATE TABLE IF NOT EXISTS public.registry_migrations (',
  '  version integer PRIMARY KEY,',
  '  name text NOT NULL,',
  '  sha256 text NOT NULL,',
  '  applied_at timestamptz NOT NULL DEFAULT now()',
  ')',
].join('\n')
const READ_LEDGER_SQL = 'SELECT version, name, sha256 FROM public.registry_migrations ORDER BY version ASC'
const INSERT_LEDGER_SQL =
  'INSERT INTO public.registry_migrations (version, name, sha256, applied_at) VALUES ($1, $2, $3, now())'

// Value-free refusal or execution failure from the migration runner. Never carries SQL,
// credentials, raw driver error messages, or database values.
// The statements that open, end or split a transaction. The runner wraps each file in its own
// transaction, so a file holding one of these could commit part of itself before failing.
const transactionControl = [
  ['START', 'TRANSACTION'], ['PREPARE', 'TRANSACTION'], ['COMMIT', 'PREPARED'], ['ROLLBACK', 'PREPARED'],
  ['BEGIN'], ['COMMIT'], ['END'], ['ROLLBACK'], ['ABORT'], ['SAVEPOINT'], ['RELEASE'],
]
const wordCharacter = /[\p{L}\p{N}_$]/u

// The first transaction control statement in sql, as its keywords ('COMMIT PREPARED'), or null.
// Only the first words of each statement count: comments, quoted strings, quoted identifiers and
// dollar-quoted bodies are skipped, and a BEGIN ATOMIC body is part of its statement.
export function transactionControlStatement(sql) {
  let words = []
  let atomic = 0
  let index = 0
  const found = () => transactionControl.find(phrase => phrase.every((word, at) => words[at] === word))
  while (index < sql.length) {
    const char = sql[index]
    const next = sql[index + 1]
    if (char === '-' && next === '-') {
      const end = sql.indexOf('\n', index)
      index = end < 0 ? sql.length : end + 1
    } else if (char === '/' && next === '*') {
      let depth = 1
      index += 2
      while (index < sql.length && depth > 0) {
        if (sql[index] === '/' && sql[index + 1] === '*') { depth++; index += 2 } else if (sql[index] === '*' && sql[index + 1] === '/') { depth--; index += 2 } else index++
      }
    } else if (char === "'" || char === '"') {
      const escapes = char === "'" && /^[Ee]$/u.test(sql[index - 1] ?? '') && !wordCharacter.test(sql[index - 2] ?? '')
      index++
      while (index < sql.length) {
        if (escapes && sql[index] === '\\') index += 2
        else if (sql[index] === char && sql[index + 1] === char) index += 2
        else if (sql[index] === char) { index++; break } else index++
      }
      words.push('')
    } else if (char === '$' && !wordCharacter.test(sql[index - 1] ?? '')) {
      const tag = /^\$(?:[\p{L}_][\p{L}\p{N}_]*)?\$/u.exec(sql.slice(index))
      if (tag) {
        const end = sql.indexOf(tag[0], index + tag[0].length)
        index = end < 0 ? sql.length : end + tag[0].length
        words.push('')
      } else index++
    } else if (char === ';') {
      if (atomic === 0) {
        const phrase = found()
        if (phrase) return phrase.join(' ')
        words = []
      }
      index++
    } else if (wordCharacter.test(char)) {
      const start = index
      while (index < sql.length && wordCharacter.test(sql[index])) index++
      const word = sql.slice(start, index).toUpperCase()
      if (words.at(-1) === 'BEGIN' && word === 'ATOMIC' && words.length > 1) atomic++
      else if (atomic > 0 && word === 'CASE') atomic++
      else if (atomic > 0 && word === 'END') atomic--
      words.push(word)
    } else {
      if (!/\s/u.test(char)) words.push('')
      index++
    }
  }
  const phrase = atomic === 0 && found()
  return phrase ? phrase.join(' ') : null
}

export class MigrationError extends Error {
  constructor(code, message, { connection, file, version, cleanupFailures = [] } = {}) {
    super(message)
    this.name = 'MigrationError'
    this.code = code
    if (connection !== undefined) this.connection = connection
    if (file !== undefined) this.file = file
    if (version !== undefined) this.version = version
    this.cleanupFailures = Object.freeze([...cleanupFailures])
  }
}

// Value-free refusal for invalid manifest.connections declarations and migration inventories.
// Never carries raw invalid names, directories, filenames, extra keys, or mapped addresses.
export class ManifestConnectionsError extends Error {
  constructor(message) {
    super(message)
    this.name = 'ManifestConnectionsError'
  }
}

function parseManifestMigrations(name, migrations) {
  if (!isPlainObject(migrations)) {
    throw new ManifestConnectionsError(
      `The preview manifest migrations for connection ${name} must be an object.`,
    )
  }
  if (!Object.hasOwn(migrations, 'directory') || !Object.hasOwn(migrations, 'files')) {
    throw new ManifestConnectionsError(
      `The preview manifest migrations for connection ${name} must declare directory and files.`,
    )
  }
  if (Object.keys(migrations).length !== 2) {
    throw new ManifestConnectionsError(
      `The preview manifest migrations for connection ${name} carry an unexpected field.`,
    )
  }
  const expectedDirectory = `migrations/${name}`
  if (typeof migrations.directory !== 'string' || migrations.directory !== expectedDirectory) {
    throw new ManifestConnectionsError(
      `The preview manifest migrations directory for connection ${name} must be ${expectedDirectory}.`,
    )
  }
  const { files: rawFiles } = migrations
  if (!Array.isArray(rawFiles)) {
    throw new ManifestConnectionsError(
      `The preview manifest migration files for connection ${name} must be an array.`,
    )
  }
  const seenVersions = new Set()
  let previousVersion = -1
  const files = []
  for (const fileName of rawFiles) {
    if (typeof fileName !== 'string') {
      throw new ManifestConnectionsError(
        `The preview manifest lists a non-string migration file for connection ${name}.`,
      )
    }
    const parsed = parseMigrationFileName(fileName)
    if (!parsed) {
      throw new ManifestConnectionsError(
        `The preview manifest lists an invalid migration file name for connection ${name}.`,
      )
    }
    if (seenVersions.has(parsed.version)) {
      throw new ManifestConnectionsError(
        `The preview manifest lists duplicate migration version ${parsed.prefix} for connection ${name}.`,
      )
    }
    seenVersions.add(parsed.version)
    if (parsed.version <= previousVersion) {
      throw new ManifestConnectionsError(
        `The preview manifest migration files for connection ${name} must be in ascending version order.`,
      )
    }
    previousVersion = parsed.version
    files.push(Object.freeze({
      version: parsed.version,
      name: fileName,
      path: `${expectedDirectory}/${fileName}`,
    }))
  }
  return Object.freeze({
    directory: expectedDirectory,
    files: Object.freeze(files),
  })
}

// Parse and validate manifest.connections without I/O. Produces the kind Map used by
// connectionReferences and mountedConnections, the per-connection postgres migration
// inventory, and the exact canonical bundle paths to retain while hashing the bundle.
// Mapped connection addresses (host, port, database, credentials) are validated separately
// by mountedConnections and are refused here.
export function parseManifestConnections(value) {
  const connections = new Map()
  const migrations = new Map()
  if (value === undefined) {
    return Object.freeze({
      connections,
      migrations,
      migrationPaths: Object.freeze([]),
    })
  }
  if (!isPlainObject(value)) {
    throw new ManifestConnectionsError('The preview manifest connections must be an object.')
  }
  const migrationPaths = []
  for (const [name, entry] of Object.entries(value)) {
    if (!isValidConnectionName(name) || !isPlainObject(entry)) {
      throw new ManifestConnectionsError('The preview manifest has an invalid connection declaration.')
    }
    const kind = Object.hasOwn(entry, 'kind') ? entry.kind : undefined
    if (kind !== 'postgres' && kind !== 'tcp') {
      throw new ManifestConnectionsError('The preview manifest has an invalid connection declaration.')
    }
    const hasMigrations = Object.hasOwn(entry, 'migrations')
    if (Object.keys(entry).length !== (hasMigrations ? 2 : 1)) {
      throw new ManifestConnectionsError(
        `The preview manifest connection ${name} carries an unexpected field.`,
      )
    }
    connections.set(name, kind)
    if (!hasMigrations) continue
    if (kind !== 'postgres') {
      throw new ManifestConnectionsError(
        `The preview manifest only supports migrations on postgres connections (connection ${name}).`,
      )
    }
    const inventory = parseManifestMigrations(name, entry.migrations)
    migrations.set(name, inventory)
    for (const file of inventory.files) {
      migrationPaths.push(file.path)
    }
  }
  migrationPaths.sort()
  return Object.freeze({
    connections,
    migrations,
    migrationPaths: Object.freeze(migrationPaths),
  })
}

const connectionSuffix = connection => (connection !== undefined ? ` for connection ${connection}` : '')

const formatVersion = version => String(version).padStart(4, '0')

const formatConnectionMessage = (connection, body) =>
  (connection !== undefined
    ? `Connection ${connection}: ${body}`
    : `${body[0].toUpperCase()}${body.slice(1)}`)

const formatTimeout = timeoutMs => (timeoutMs % 1000 === 0 ? `${timeoutMs / 1000}s` : `${timeoutMs}ms`)

function defaultCleanupReporter({ step, connection, file }) {
  const subject = file !== undefined ? ` (${file})` : ''
  console.error(`Migration cleanup failed during ${step}${connectionSuffix(connection)}${subject}.`)
}

function defaultSuccessReporter(line) {
  console.log(line)
}

function formatSuccessMessage(connection, { declared, appliedCount, highestVersion }) {
  if (!declared) {
    return `Connection ${connection}: no migrations declared.`
  }
  const versionLabel = highestVersion !== null ? formatVersion(highestVersion) : 'none'
  return `Connection ${connection}: migrations at version ${versionLabel}, ${appliedCount} applied now.`
}

function fallbackCleanupReporter({ step, connection, file }) {
  const subject = file !== undefined ? ` (${file})` : ''
  console.error(
    `Migration cleanup failed during ${step}${connectionSuffix(connection)}${subject}, and the cleanup error reporter failed.`,
  )
}

function createCleanupRecorder(connection, onCleanupError) {
  const failures = []
  const record = (step, details = {}) => {
    failures.push(step)
    const event = Object.freeze({
      step,
      ...(connection !== undefined && { connection }),
      ...(details.file !== undefined && { file: details.file }),
      ...(details.version !== undefined && { version: details.version }),
    })
    try {
      onCleanupError(event)
    } catch {
      try {
        fallbackCleanupReporter(event)
      } catch {
        // Best-effort fallback cannot mask the migration outcome or block unlock.
      }
    }
  }
  return { failures, record }
}

async function runOrFail(action, message, details) {
  try {
    return await action()
  } catch {
    throw new MigrationError(MIGRATION_ERROR_CODES.failed, message, details)
  }
}

// Snapshot every file's raw bytes synchronously before hashing and before any await so
// caller mutation cannot cause the executed SQL to diverge from the recorded digest.
function prepareMigrations(migrations) {
  if (!Array.isArray(migrations)) {
    throw new TypeError('Migrations must be an array of { name, bytes } entries.')
  }
  const prepared = []
  let previousVersion = -1
  for (const entry of migrations) {
    if (entry === null || typeof entry !== 'object') {
      throw new TypeError('Each migration entry must be an object with name and bytes.')
    }
    const parsed = parseMigrationFileName(entry.name)
    if (!parsed) {
      throw new TypeError('Each migration entry must have a validated migration filename.')
    }
    if (!(entry.bytes instanceof Uint8Array)) {
      throw new TypeError('Each migration entry must provide exact file bytes as a Uint8Array.')
    }
    const { version } = parsed
    if (version <= previousVersion) {
      throw new TypeError('Migration entries must be in strictly ascending version order.')
    }
    previousVersion = version
    const bytes = Buffer.from(entry.bytes)
    const sha256 = createHash('sha256').update(bytes).digest('hex')
    prepared.push({ version, name: entry.name, bytes, sha256 })
  }
  return prepared
}

function parseVersion(value) {
  if (Number.isSafeInteger(value) && value >= 0) return value
  if (typeof value === 'string' && /^[0-9]+$/u.test(value)) {
    const parsed = Number(value)
    if (Number.isSafeInteger(parsed) && parsed >= 0) return parsed
  }
  return NaN
}

function parseLedgerRows(rows, connection) {
  const invalidLedger = version => {
    const versionSuffix = Number.isSafeInteger(version) && version >= 0 && version <= MAX_MIGRATION_VERSION
      ? ` at version ${formatVersion(version)}`
      : ''
    return new MigrationError(
      MIGRATION_ERROR_CODES.failed,
      `The migration ledger${connectionSuffix(connection)} contains an invalid entry${versionSuffix}.`,
      { connection },
    )
  }
  if (!Array.isArray(rows)) throw invalidLedger()
  const seen = new Set()
  const parsed = []
  for (const row of rows) {
    if (row === null || typeof row !== 'object') throw invalidLedger()
    const version = parseVersion(row.version)
    const parsedName = parseMigrationFileName(row.name)
    if (!Number.isSafeInteger(version) || seen.has(version) || !parsedName
      || parsedName.version !== version
      || typeof row.sha256 !== 'string' || !digestHexPattern.test(row.sha256)) {
      throw invalidLedger(version)
    }
    seen.add(version)
    parsed.push({ version, name: row.name, sha256: row.sha256 })
  }
  parsed.sort((left, right) => left.version - right.version)
  return parsed
}

async function acquireLock(client, lockTimeoutMs, lockParams, connection, recordCleanupFailure) {
  const target = connectionSuffix(connection)
  await runOrFail(
    () => client.query(SET_LOCK_TIMEOUT_SQL, [`${lockTimeoutMs}ms`]),
    `Could not acquire the migration lock${target}.`,
    { connection },
  )
  try {
    await client.query(ADVISORY_LOCK_SQL, lockParams)
  } catch (error) {
    const lockError = error?.code === pgLockNotAvailable
      ? new MigrationError(
          MIGRATION_ERROR_CODES.locked,
          `Could not acquire the migration lock${target} within ${formatTimeout(lockTimeoutMs)}.`,
          { connection },
        )
      : new MigrationError(
          MIGRATION_ERROR_CODES.failed,
          `Could not acquire the migration lock${target}.`,
          { connection },
        )
    try {
      await client.query(RESET_LOCK_TIMEOUT_SQL)
    } catch {
      recordCleanupFailure('reset-lock-timeout')
    }
    throw lockError
  }
}

async function checkLedgerExists(client, connection) {
  const result = await runOrFail(
    () => client.query(CHECK_LEDGER_SQL),
    `Could not check the migration ledger${connectionSuffix(connection)}.`,
    { connection },
  )
  const rows = result?.rows
  if (!Array.isArray(rows) || rows.length !== 1 || typeof rows[0]?.exists !== 'boolean') {
    throw new MigrationError(
      MIGRATION_ERROR_CODES.failed,
      `The migration ledger check${connectionSuffix(connection)} returned an invalid result.`,
      { connection },
    )
  }
  return rows[0].exists
}

function findNextUnusedVersion(highestApplied, byVersion) {
  for (let candidate = highestApplied + 1; candidate <= MAX_MIGRATION_VERSION; candidate += 1) {
    if (!byVersion.has(candidate)) return candidate
  }
  return null
}

// Compare every applied ledger entry and declared bundle file before decoding or executing any SQL.
// The lowest version with a problem decides the refusal code; nothing is applied when any problem exists.
function verifyLedger(ledgerRows, prepared, byVersion, connection) {
  const ledgerByVersion = new Map(ledgerRows.map(row => [row.version, row]))
  const highestApplied = ledgerRows.length > 0 ? ledgerRows[ledgerRows.length - 1].version : -1
  const highestLabel = highestApplied >= 0 ? formatVersion(highestApplied) : ''
  const allVersions = [...new Set([
    ...ledgerRows.map(row => row.version),
    ...prepared.map(entry => entry.version),
  ])].sort((left, right) => left - right)

  const appliedVersions = new Set()
  const skipped = []
  for (const version of allVersions) {
    const row = ledgerByVersion.get(version)
    const current = byVersion.get(version)
    if (row && !current) {
      throw new MigrationError(
        MIGRATION_ERROR_CODES.missing,
        formatConnectionMessage(
          connection,
          `migration ${row.name} was applied to the database but is not in the bundle. Restore the file exactly as applied.`,
        ),
        { connection, file: row.name, version: row.version },
      )
    }
    if (row && current) {
      if (current.name !== row.name) {
        throw new MigrationError(
          MIGRATION_ERROR_CODES.changed,
          formatConnectionMessage(
            connection,
            `version ${formatVersion(row.version)} was applied as ${row.name} but the bundle names it ${current.name}. Restore the applied name.`,
          ),
          { connection, file: row.name, version: row.version },
        )
      }
      if (current.sha256 !== row.sha256) {
        const recovery = highestApplied < MAX_MIGRATION_VERSION
          ? `Restore the applied content and put the change in a new file numbered above ${highestLabel}.`
          : `Restore the applied content. Version ${highestLabel} is already the maximum four-digit migration version, so no new file can be numbered above it.`
        throw new MigrationError(
          MIGRATION_ERROR_CODES.changed,
          formatConnectionMessage(
            connection,
            `migration ${current.name} differs from the copy applied to the database. ${recovery}`,
          ),
          { connection, file: current.name, version: row.version },
        )
      }
      appliedVersions.add(version)
      skipped.push(current.name)
      continue
    }
    if (version < highestApplied) {
      let recovery
      if (highestApplied >= MAX_MIGRATION_VERSION) {
        recovery = `Version ${highestLabel} is already the maximum four-digit migration version, so no file can be numbered above it.`
      } else {
        const nextUnused = findNextUnusedVersion(highestApplied, byVersion)
        recovery = nextUnused !== null
          ? `Renumber it above ${highestLabel}, for example ${formatVersion(nextUnused)}_${current.name.slice(5)}.`
          : `Renumber it above ${highestLabel}.`
      }
      throw new MigrationError(
        MIGRATION_ERROR_CODES.outOfOrder,
        formatConnectionMessage(
          connection,
          `migration ${current.name} is not applied, but version ${highestLabel} already is. ${recovery}`,
        ),
        { connection, file: current.name, version: current.version },
      )
    }
  }
  return { appliedVersions, skipped }
}

function decodeMigrationSql(entry, connection) {
  const target = connectionSuffix(connection)
  let sql
  try {
    sql = utf8Decoder.decode(entry.bytes)
  } catch {
    throw new MigrationError(
      MIGRATION_ERROR_CODES.failed,
      `Migration ${entry.name}${target} is not valid UTF-8.`,
      { connection, file: entry.name, version: entry.version },
    )
  }
  if (sql.includes('\0')) {
    throw new MigrationError(
      MIGRATION_ERROR_CODES.failed,
      `Migration ${entry.name}${target} contains a NUL byte.`,
      { connection, file: entry.name, version: entry.version },
    )
  }
  return sql
}

async function applyFile(client, entry, { connection, ensureLedger }, recordCleanupFailure) {
  const sql = decodeMigrationSql(entry, connection)
  let inTransaction = false
  try {
    await client.query('BEGIN')
    inTransaction = true
    if (ensureLedger) {
      await client.query(ENSURE_LEDGER_SQL)
    }
    // Use the single-argument simple query protocol so multi-statement SQL files
    // execute directly in PostgreSQL without a client-side SQL parser.
    await client.query(sql)
    await client.query(INSERT_LEDGER_SQL, [entry.version, entry.name, entry.sha256])
    await client.query('COMMIT')
  } catch {
    const migrationFailed = new MigrationError(
      MIGRATION_ERROR_CODES.failed,
      `Migration ${entry.name}${connectionSuffix(connection)} failed.`,
      { connection, file: entry.name, version: entry.version },
    )
    if (inTransaction) {
      try {
        await client.query('ROLLBACK')
      } catch {
        recordCleanupFailure('rollback', { file: entry.name, version: entry.version })
      }
    }
    throw migrationFailed
  }
}

async function applyPreparedMigrations(client, prepared, { connection, lockTimeoutMs, onCleanupError }) {
  const byVersion = new Map(prepared.map(entry => [entry.version, entry]))
  const target = connectionSuffix(connection)
  const lockParams = [MIGRATION_LOCK_KEY[0], MIGRATION_LOCK_KEY[1]]
  const cleanup = createCleanupRecorder(connection, onCleanupError)

  const applied = []
  let skipped = []
  let lockAcquired = false
  let failure

  try {
    await acquireLock(client, lockTimeoutMs, lockParams, connection, cleanup.record)
    lockAcquired = true

    await runOrFail(
      () => client.query(RESET_LOCK_TIMEOUT_SQL),
      `Could not reset the migration lock timeout${target}.`,
      { connection },
    )
    let ledgerExists = await checkLedgerExists(client, connection)
    const ledgerRows = ledgerExists
      ? parseLedgerRows(
          (await runOrFail(
            () => client.query(READ_LEDGER_SQL),
            `Could not read the migration ledger${target}.`,
            { connection },
          ))?.rows,
          connection,
        )
      : []

    const verified = verifyLedger(ledgerRows, prepared, byVersion, connection)
    skipped = verified.skipped

    const pending = prepared.filter(entry => !verified.appliedVersions.has(entry.version))
    // Refuse a pending file with its own transaction control before any pending file runs.
    for (const entry of pending) {
      const statement = transactionControlStatement(decodeMigrationSql(entry, connection))
      if (statement !== null) {
        throw new MigrationError(
          MIGRATION_ERROR_CODES.failed,
          `Migration ${entry.name}${target} contains ${statement}. The runner runs each file in one transaction it opens and commits, so leave transaction control out of migration files.`,
          { connection, file: entry.name, version: entry.version },
        )
      }
    }
    for (const entry of pending) {
      await applyFile(client, entry, { connection, ensureLedger: !ledgerExists }, cleanup.record)
      ledgerExists = true
      applied.push(entry.name)
    }
  } catch (error) {
    failure = error
  } finally {
    if (lockAcquired) {
      try {
        const result = await client.query(ADVISORY_UNLOCK_SQL, lockParams)
        if (result?.rows?.[0]?.unlocked !== true) {
          cleanup.record('unlock')
        }
      } catch {
        cleanup.record('unlock')
      }
    }
  }

  if (failure !== undefined) {
    if (failure instanceof MigrationError && cleanup.failures.length > 0) {
      failure.cleanupFailures = Object.freeze([...cleanup.failures])
    }
    throw failure
  }

  if (cleanup.failures.length > 0) {
    throw new MigrationError(
      MIGRATION_ERROR_CODES.failed,
      `Migration cleanup failed${target} (${cleanup.failures.join(', ')}).`,
      { connection, cleanupFailures: cleanup.failures },
    )
  }

  return Object.freeze({
    applied: Object.freeze(applied),
    skipped: Object.freeze(skipped),
  })
}

// Apply already-validated SQL migrations in ascending numeric order on a dedicated
// single-session pg-compatible client (never a pool). Serializes concurrent hosts via a
// database-scoped session advisory lock bounded by lockTimeoutMs, reads the ledger only
// when public.registry_migrations already exists, verifies the entire ledger and bundle
// before executing any file, and runs each unapplied file (creating the ledger inside the
// first file's transaction when absent) plus its ledger insert in one transaction.
export async function applyMigrations(client, migrations, options = {}) {
  if (client === null || typeof client !== 'object' || typeof client.query !== 'function') {
    throw new TypeError('A dedicated pg-compatible client with a query method is required.')
  }
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('Migration options must be an object.')
  }
  const {
    connection,
    lockTimeoutMs = DEFAULT_LOCK_TIMEOUT_MS,
    onCleanupError = defaultCleanupReporter,
  } = options
  if (connection !== undefined && !isValidConnectionName(connection)) {
    throw new TypeError('Connection name must be a valid connection identifier.')
  }
  if (!isValidLockTimeoutMs(lockTimeoutMs)) {
    throw new TypeError('lockTimeoutMs must be a positive integer within PostgreSQL timeout bounds.')
  }
  if (typeof onCleanupError !== 'function') {
    throw new TypeError('onCleanupError must be a function.')
  }

  const prepared = prepareMigrations(migrations)
  return applyPreparedMigrations(client, prepared, { connection, lockTimeoutMs, onCleanupError })
}

function prepareConnectionPlans(manifestConnections, migrationBytes) {
  if (manifestConnections === null || typeof manifestConnections !== 'object' || Array.isArray(manifestConnections)
    || !(manifestConnections.connections instanceof Map)
    || !(manifestConnections.migrations instanceof Map)) {
    throw new TypeError('manifestConnections must be the output of parseManifestConnections.')
  }
  if (!(migrationBytes instanceof Map)) {
    throw new TypeError('migrationBytes must be a Map of bundle path to Uint8Array.')
  }

  const postgresNames = []
  for (const [name, kind] of manifestConnections.connections) {
    if (!isValidConnectionName(name) || (kind !== 'postgres' && kind !== 'tcp')) {
      throw new TypeError('manifestConnections contains an invalid connection entry.')
    }
    if (kind === 'postgres') {
      postgresNames.push(name)
    }
  }
  postgresNames.sort()

  for (const name of manifestConnections.migrations.keys()) {
    if (manifestConnections.connections.get(name) !== 'postgres') {
      throw new TypeError('manifestConnections migrations must belong to declared postgres connections.')
    }
  }

  const expectedPaths = []
  const plans = []
  for (const name of postgresNames) {
    if (!manifestConnections.migrations.has(name)) {
      plans.push({ connection: name, declared: false, prepared: null, highestVersion: null })
      continue
    }
    const inventory = manifestConnections.migrations.get(name)
    const expectedDirectory = `migrations/${name}`
    if (!isPlainObject(inventory) || inventory.directory !== expectedDirectory || !Array.isArray(inventory.files)) {
      throw new TypeError(`manifestConnections has an invalid migrations inventory for connection ${name}.`)
    }
    const entries = []
    for (const file of inventory.files) {
      if (!isPlainObject(file)) {
        throw new TypeError(`manifestConnections has an invalid migration file entry for connection ${name}.`)
      }
      const parsed = parseMigrationFileName(file.name)
      if (!parsed || file.version !== parsed.version || file.path !== `${expectedDirectory}/${file.name}`) {
        throw new TypeError(`manifestConnections has an invalid migration file entry for connection ${name}.`)
      }
      if (!migrationBytes.has(file.path)) {
        throw new TypeError(`Missing retained migration bytes for connection ${name} (${file.name}).`)
      }
      expectedPaths.push(file.path)
      entries.push({ name: file.name, bytes: migrationBytes.get(file.path) })
    }
    const prepared = prepareMigrations(entries)
    const highestVersion = prepared.length > 0 ? prepared[prepared.length - 1].version : null
    plans.push({ connection: name, declared: true, prepared, highestVersion })
  }

  if (manifestConnections.migrationPaths !== undefined) {
    expectedPaths.sort()
    const declaredPaths = manifestConnections.migrationPaths
    if (!Array.isArray(declaredPaths) || declaredPaths.length !== expectedPaths.length
      || declaredPaths.some((path, index) => path !== expectedPaths[index])) {
      throw new TypeError('manifestConnections migrationPaths does not match the declared migrations.')
    }
  }

  return plans
}

// Run startup migrations for all declared postgres connections in ascending name order.
// Validates manifest structure, options, and every needed retained bundle byte buffer
// before any I/O. Undeclared postgres connections report that no migrations are declared
// without connecting; declared connections (including empty folders) acquire a dedicated
// client via connect(name), apply their prepared migrations, always end the acquired
// client, and stop on the first failure.
export async function runConnectionMigrations(manifestConnections, migrationBytes, options = {}) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('Migration runner options must be an object.')
  }
  const {
    connect,
    lockTimeoutMs = DEFAULT_LOCK_TIMEOUT_MS,
    onSuccess = defaultSuccessReporter,
    onCleanupError = defaultCleanupReporter,
  } = options
  if (typeof connect !== 'function') {
    throw new TypeError('A connect callback returning a dedicated pg-compatible client is required.')
  }
  if (!isValidLockTimeoutMs(lockTimeoutMs)) {
    throw new TypeError('lockTimeoutMs must be a positive integer within PostgreSQL timeout bounds.')
  }
  if (typeof onSuccess !== 'function') {
    throw new TypeError('onSuccess must be a function.')
  }
  if (typeof onCleanupError !== 'function') {
    throw new TypeError('onCleanupError must be a function.')
  }

  const plans = prepareConnectionPlans(manifestConnections, migrationBytes)
  const results = []

  for (const plan of plans) {
    const { connection, declared, prepared, highestVersion } = plan
    if (!declared) {
      const message = formatSuccessMessage(connection, { declared: false, appliedCount: 0, highestVersion: null })
      const entry = Object.freeze({
        connection,
        declared: false,
        applied: Object.freeze([]),
        skipped: Object.freeze([]),
        appliedCount: 0,
        highestVersion: null,
        message,
      })
      onSuccess(message)
      results.push(entry)
      continue
    }

    const cleanup = createCleanupRecorder(connection, onCleanupError)
    let client
    try {
      client = await connect(connection)
    } catch (error) {
      if (error instanceof MigrationError) throw error
      throw new MigrationError(
        MIGRATION_ERROR_CODES.failed,
        `Could not connect to connection ${connection} for migrations.`,
        { connection },
      )
    }

    if (client === null || typeof client !== 'object'
      || typeof client.query !== 'function' || typeof client.end !== 'function') {
      if (client !== null && typeof client === 'object' && typeof client.end === 'function') {
        try {
          await client.end()
        } catch {
          cleanup.record('close')
        }
      }
      throw new TypeError('connect must return a dedicated pg-compatible client with query and end methods.')
    }

    let outcome
    let failure
    try {
      outcome = await applyPreparedMigrations(client, prepared, {
        connection,
        lockTimeoutMs,
        onCleanupError,
      })
    } catch (error) {
      failure = error
    } finally {
      try {
        await client.end()
      } catch {
        cleanup.record('close')
      }
    }

    if (failure !== undefined) {
      if (failure instanceof MigrationError && cleanup.failures.length > 0) {
        failure.cleanupFailures = Object.freeze([...failure.cleanupFailures, ...cleanup.failures])
      }
      throw failure
    }

    if (cleanup.failures.length > 0) {
      throw new MigrationError(
        MIGRATION_ERROR_CODES.failed,
        `Migration cleanup failed${connectionSuffix(connection)} (${cleanup.failures.join(', ')}).`,
        { connection, cleanupFailures: cleanup.failures },
      )
    }

    const appliedCount = outcome.applied.length
    const message = formatSuccessMessage(connection, { declared: true, appliedCount, highestVersion })
    const entry = Object.freeze({
      connection,
      declared: true,
      applied: outcome.applied,
      skipped: outcome.skipped,
      appliedCount,
      highestVersion,
      message,
    })
    onSuccess(message)
    results.push(entry)
  }

  return Object.freeze(results)
}
