import { constants } from 'node:fs'
import { lstat, mkdir, open, readdir, realpath, writeFile } from 'node:fs/promises'
import { isAbsolute, join, relative, sep } from 'node:path'

export const connectionName = /^[a-z](?:[a-z0-9-]{0,28}[a-z0-9])?$/u
export const migrationFileName = /^([0-9]{4})_[a-z0-9_-]+\.sql$/u
// The largest migration file a preview stages; rstack dev reads staged files
// with the same bound.
export const maximumMigrationFileBytes = 1024 * 1024

// The statements that open, end or split a transaction. Both runners wrap each file in its own
// transaction, so a file holding one of these could commit part of itself before failing. This
// is the same rule as transactionControlStatement in the reference host's migrations.mjs.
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

const plainObject = value => typeof value === 'object' && value !== null && !Array.isArray(value)

function inside(root, file) {
  const local = relative(root, file)
  return Boolean(local) && local !== '..' && !local.startsWith('..' + sep) && !isAbsolute(local)
}

export function packagedMigrationsDirectory(name) {
  if (typeof name !== 'string' || !connectionName.test(name)) {
    throw new Error('Invalid preview manifest connections inventory.')
  }
  return 'migrations/' + name
}

function validateMigrationFiles(files, name) {
  if (!Array.isArray(files)) {
    throw new Error('Invalid preview manifest connections inventory: migrations files for connection ' + name + ' must be an array.')
  }
  const seenVersions = new Set()
  let previousVersion = -1
  for (const file of files) {
    const match = typeof file === 'string' ? migrationFileName.exec(file) : null
    if (!match) {
      throw new Error('Invalid preview manifest connections inventory: invalid migration file name for connection ' + name + '.')
    }
    const prefix = match[1]
    const version = Number(prefix)
    if (seenVersions.has(version)) {
      throw new Error('Invalid preview manifest connections inventory: duplicate migration version ' + prefix + ' for connection ' + name + '.')
    }
    seenVersions.add(version)
    if (version < previousVersion) {
      throw new Error('Invalid preview manifest connections inventory: migration files for connection ' + name + ' must be in ascending version order.')
    }
    previousVersion = version
  }
  return [...files]
}

function parseConnections(connections, mode) {
  if (!plainObject(connections)) {
    throw new Error('Invalid preview manifest connections inventory.')
  }
  const parsed = []
  for (const [name, entry] of Object.entries(connections)) {
    if (!connectionName.test(name) || !plainObject(entry) || !['postgres', 'tcp'].includes(entry.kind)) {
      throw new Error('Invalid preview manifest connections inventory.')
    }
    const keys = Object.keys(entry)
    const hasMigrations = Object.hasOwn(entry, 'migrations')
    if (keys.length !== (hasMigrations ? 2 : 1)) {
      throw new Error('Invalid preview manifest connections inventory.')
    }
    if (!hasMigrations) {
      parsed.push([name, { kind: entry.kind }])
      continue
    }
    if (entry.kind !== 'postgres') {
      throw new Error('Invalid preview manifest connections inventory: only postgres connections support migrations.')
    }
    const migrations = entry.migrations
    if (!plainObject(migrations) || Object.keys(migrations).length !== 2
      || !Object.hasOwn(migrations, 'directory') || !Object.hasOwn(migrations, 'files')) {
      throw new Error('Invalid preview manifest connections inventory: invalid migrations descriptor for connection ' + name + '.')
    }
    const { directory, files } = migrations
    const validDirectory = mode === 'plan'
      ? typeof directory === 'string' && isAbsolute(directory) && !directory.includes('\0')
      : directory === packagedMigrationsDirectory(name)
    if (!validDirectory) {
      throw new Error('Invalid preview manifest connections inventory: invalid migrations directory for connection ' + name + '.')
    }
    parsed.push([name, { kind: 'postgres', migrations: { directory, files: validateMigrationFiles(files, name) } }])
  }
  return parsed
}

// Validate the connections inventory carried by a built preview manifest.
export function validateManifestConnections(connections) {
  if (connections === undefined) return {}
  parseConnections(connections, 'manifest')
  return connections
}

// Project checked build-plan connections into the relocatable manifest shape.
// Connections without migrations keep their exact shape; postgres migrations
// carry only the connection-specific bundle directory and ordered filenames.
export function projectManifestConnections(connections) {
  if (connections === undefined) return undefined
  return Object.fromEntries(parseConnections(connections, 'plan').map(([name, entry]) => [
    name,
    entry.migrations === undefined
      ? { kind: entry.kind }
      : {
          kind: 'postgres',
          migrations: {
            directory: packagedMigrationsDirectory(name),
            files: [...entry.migrations.files],
          },
        },
  ]))
}

// Validate each connection's migration directory inside the checked workspace
// and read its ordered regular SQL files without following symbolic links.
export async function collectConnectionMigrations(connections, workspaceRoot) {
  if (connections === undefined) return []
  const withMigrations = parseConnections(connections, 'plan').filter(([, entry]) => entry.migrations !== undefined)
  if (withMigrations.length === 0) return []
  if (typeof workspaceRoot !== 'string' || !isAbsolute(workspaceRoot) || workspaceRoot.includes('\0')) {
    throw new Error('A preview workspace root must be an absolute path.')
  }
  const workspace = await realpath(workspaceRoot)
  const collected = []
  for (const [name, { migrations }] of withMigrations) {
    const sourceDir = migrations.directory
    let dirStat
    let canonicalDir
    try {
      dirStat = await lstat(sourceDir)
      canonicalDir = await realpath(sourceDir)
    } catch {
      throw new Error('Migrations directory for connection ' + name + ' must be a canonical directory inside the workspace.')
    }
    if (!dirStat.isDirectory() || dirStat.isSymbolicLink() || canonicalDir !== sourceDir || !inside(workspace, canonicalDir)) {
      throw new Error('Migrations directory for connection ' + name + ' must be a canonical directory inside the workspace.')
    }
    const dirents = await readdir(canonicalDir, { withFileTypes: true })
    const actual = new Set()
    const safeName = value => value.replace(/[\x00-\x1f\x7f]/gu, '?')
    for (const dirent of [...dirents].sort((left, right) => Buffer.compare(Buffer.from(left.name), Buffer.from(right.name)))) {
      if (!dirent.isFile()) {
        throw new Error('Migrations directory for connection ' + name + ' must contain only regular SQL files.')
      }
      if (!migrationFileName.test(dirent.name)) {
        throw new Error('Unexpected file ' + safeName(dirent.name) + ' in migrations directory for connection ' + name + '.')
      }
      actual.add(dirent.name)
    }
    const declared = new Set(migrations.files)
    for (const actualName of actual) {
      if (!declared.has(actualName)) {
        throw new Error('Unexpected file ' + safeName(actualName) + ' in migrations directory for connection ' + name + '.')
      }
    }
    for (const fileName of migrations.files) {
      if (!actual.has(fileName)) {
        throw new Error('Missing migration file ' + fileName + ' for connection ' + name + '.')
      }
    }
    const files = []
    for (const fileName of migrations.files) {
      const sourcePath = join(canonicalDir, fileName)
      let handle
      try {
        handle = await open(sourcePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
        if (!(await handle.stat()).isFile()) {
          throw new Error('Migrations directory for connection ' + name + ' must contain only regular SQL files.')
        }
        if (await realpath(sourcePath) !== sourcePath) {
          throw new Error('A migration file for connection ' + name + ' resolves outside its checked directory.')
        }
        const tooLarge = () => new Error('Migration file ' + fileName + ' for connection ' + name + ' exceeds '
          + maximumMigrationFileBytes + ' bytes (1 MiB). Split it into smaller numbered files.')
        // Read at most one byte past the limit, so a file growing during the read is still refused.
        const buffer = Buffer.alloc(maximumMigrationFileBytes + 1)
        let length = 0
        while (length < buffer.length) {
          const { bytesRead } = await handle.read(buffer, length, buffer.length - length, length)
          if (bytesRead === 0) break
          length += bytesRead
        }
        if (length > maximumMigrationFileBytes) throw tooLarge()
        const bytes = buffer.subarray(0, length)
        const statement = transactionControlStatement(bytes.toString('utf8'))
        if (statement !== null) {
          throw new Error('Migration file ' + fileName + ' for connection ' + name + ' contains ' + statement
            + '. Each migration file runs in one transaction the runner opens and commits, so leave transaction control out of migration files.')
        }
        files.push({ name: fileName, bytes })
      } catch (error) {
        if (error.code === 'ELOOP') {
          throw new Error('Migrations directory for connection ' + name + ' must contain only regular SQL files.')
        }
        throw error
      } finally {
        await handle?.close()
      }
    }
    collected.push({ name, directory: packagedMigrationsDirectory(name), files })
  }
  return collected
}

// Write validated migration files into migrations/<connection>/<file> inside
// the bundle directory, outside static output and function modules.
export async function writeConnectionMigrations(collected, bundleDirectory) {
  const nonEmpty = collected.filter(entry => entry.files.length > 0)
  if (nonEmpty.length === 0) return
  if (typeof bundleDirectory !== 'string' || !isAbsolute(bundleDirectory) || bundleDirectory.includes('\0')) {
    throw new Error('The preview bundle directory must be an absolute directory.')
  }
  const bundleStat = await lstat(bundleDirectory).catch(() => undefined)
  if (!bundleStat?.isDirectory() || bundleStat.isSymbolicLink()) {
    throw new Error('The preview bundle directory must be an absolute directory.')
  }
  const bundleRoot = await realpath(bundleDirectory)
  const migrationsRoot = join(bundleRoot, 'migrations')
  await mkdir(migrationsRoot, { mode: 0o700 })
  if (await realpath(migrationsRoot) !== migrationsRoot || !inside(bundleRoot, migrationsRoot)) {
    throw new Error('The packaged migrations directory resolves outside the bundle.')
  }
  for (const { name, directory, files } of nonEmpty) {
    if (!connectionName.test(name) || directory !== packagedMigrationsDirectory(name)) {
      throw new Error('Invalid preview manifest connections inventory.')
    }
    const targetDir = join(migrationsRoot, name)
    await mkdir(targetDir, { mode: 0o700 })
    if (await realpath(targetDir) !== targetDir || !inside(migrationsRoot, targetDir)) {
      throw new Error('The packaged migrations directory resolves outside the bundle.')
    }
    for (const { name: fileName, bytes } of files) {
      if (!migrationFileName.test(fileName) || !Buffer.isBuffer(bytes)) {
        throw new Error('Invalid packaged migration file for connection ' + name + '.')
      }
      await writeFile(join(targetDir, fileName), bytes, { flag: 'wx', mode: 0o600 })
    }
  }
}

export async function packageConnectionMigrations(connections, workspaceRoot, bundleDirectory) {
  const collected = await collectConnectionMigrations(connections, workspaceRoot)
  const manifest = projectManifestConnections(connections)
  await writeConnectionMigrations(collected, bundleDirectory)
  return manifest
}
