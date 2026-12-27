import childProcess from 'node:child_process'
import fs from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

// EXIT may use the parked input after an interrupted restore. The comparisons
// stay in the runner's private scratch, outside the mounted and archived inputs.
function comparisonFile(config) {
  const parent = dirname(config)
  return join(basename(parent) === 'stopped' ? dirname(parent) : parent, 'ledger-comparisons')
}

function collectConnectionPasswords(config, passwords) {
  const directory = join(config, 'connection-credentials')
  // service-store is the generated credential of a declared service store.
  const files = fs.readdirSync(directory).filter(name => name.startsWith('connection-') || name === 'service-store')
  for (const file of files) {
    const { password } = JSON.parse(fs.readFileSync(join(directory, file), 'utf8'))
    if (typeof password !== 'string' || !password) throw new Error('Missing password')
    passwords.add(password)
  }
  if (!files.includes('connection-ledger')) throw new Error('Missing credential')
}

function collectFixturePasswords(config, passwords) {
  for (const file of [
    'breg/admin/secrets/runtime-database-url',
    'breg/admin/secrets/migration-database-url',
    'breg/rehearsal/secrets/runtime-database-url',
    'breg/rehearsal/secrets/migration-database-url',
    'session/secrets/runtime-database-url',
    'session/secrets/migration-database-url',
    'browser-passwords/REGISTRAR_PASSWORD',
    'browser-passwords/SECOND_REGISTRAR_PASSWORD',
    'thunderid/bootstrap-secrets/DB_CONFIG_PASSWORD',
    'thunderid/bootstrap-secrets/ADMIN_PASSWORD',
  ]) {
    const value = fs.readFileSync(join(config, file), 'utf8').trim()
    const password = file.endsWith('-database-url') ? decodeURIComponent(new URL(value).password) : value
    if (!password) throw new Error('Missing password')
    passwords.add(password)
  }
}

export function prepareLedgerComparisons(config) {
  try {
    const url = fs.readFileSync(join(config, 'connections-admin/admin-database-url'), 'utf8').trim()
    const admin = decodeURIComponent(new URL(url).password)
    if (!admin) throw new Error('Missing credential')
    const passwords = new Set([url, admin])
    collectConnectionPasswords(config, passwords)
    collectFixturePasswords(config, passwords)
    fs.writeFileSync(comparisonFile(config), JSON.stringify([...passwords]), { mode: 0o600, flag: 'wx' })
  } catch {
    // URL and JSON errors can include the input.
    throw new Error('Could not read the ledger proof credentials.')
  }
}

export function appendLedgerPassword(config, password) {
  // The string flag 'a' would recreate a lost file without its earlier comparisons.
  const flag = fs.constants.O_WRONLY | fs.constants.O_APPEND
  fs.writeFileSync(comparisonFile(config), '\n' + JSON.stringify([password]), { mode: 0o600, flag })
}

export function collectLedgerCredentials(config, passwords) {
  try {
    try {
      for (const line of fs.readFileSync(comparisonFile(config), 'utf8').split('\n')) {
        for (const password of JSON.parse(line)) passwords.add(password)
      }
    } finally {
      // Include the sibling and retained connections even if the snapshot is incomplete.
      collectConnectionPasswords(config, passwords)
    }
  } catch {
    throw new Error('Could not read the ledger proof credentials.')
  }
}

const collectionFailure = 'Could not collect all service logs.'

export function checkLedgerOutput(passwords, { stdout, stderr, status, error }) {
  if (typeof stdout !== 'string' || typeof stderr !== 'string') throw new Error(collectionFailure)
  const exposed = [...passwords].some(value => stdout.includes(value) || stderr.includes(value))
  // A failed command keeps its own failure even when its diagnostics contain a credential.
  if (error || status !== 0) throw new Error(collectionFailure)
  if (exposed) throw new Error('A database credential appears in a service log.')
}

function docker(args, passwords) {
  let result
  try {
    result = childProcess.spawnSync('docker', args, { encoding: 'utf8', maxBuffer: 16 << 20, timeout: 60_000 })
  } catch {
    throw new Error(collectionFailure)
  }
  checkLedgerOutput(passwords, result)
  return result.stdout
}

// Reuse the set across checkpoints so a partial read cannot discard known values.
export function checkLedgerLogs(config, composeArgs, passwords = new Set(), requiredIds = []) {
  let credentialFailure
  try {
    collectLedgerCredentials(config, passwords)
  } catch (error) {
    // A failed render may leave no ledger file. Still scan with all known values.
    credentialFailure = error
  }
  // Include exited one-shots. Docker returns each container's two streams separately.
  const ids = docker([...composeArgs, '--profile', 'setup', 'ps', '--all', '--quiet'], passwords).trim().split(/\s+/u)
  // A nonempty Compose listing can still omit a member verified before stop.
  if (requiredIds.some(id => !ids.includes(id))) throw new Error(collectionFailure)
  for (const id of ids) {
    if (!/^[0-9a-f]{12,64}$/u.test(id)) throw new Error(collectionFailure)
    docker(['logs', id], passwords)
  }
  if (credentialFailure) throw credentialFailure
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [config, ...composeArgs] = process.argv.slice(2)
  if (composeArgs.length) checkLedgerLogs(config, composeArgs)
  else prepareLedgerComparisons(config)
}
