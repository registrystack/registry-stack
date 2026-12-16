// Session's own PostgreSQL inputs, shared by every input generator because
// every profile runs the same init-postgres.sh. The migration role owns the
// session database and the runtime role may only connect; Session's migration
// grants the runtime role its table privileges. Nothing here writes to stdout.
import { randomBytes } from 'node:crypto'
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'

const roles = ['migration', 'runtime']
const files = [
  ...roles.flatMap(role => [`postgres/session-${role}-password`, `session/secrets/${role}-database-url`]),
  'session/secrets/database-ca', 'session/secrets/sealing-key',
]

// write(path, value) is the caller's owner-only writer under root.
export async function writeSessionStoreInputs(root, write) {
  for (const role of roles) {
    const password = randomBytes(32).toString('hex')
    await write(`postgres/session-${role}-password`, password)
    await write(`session/secrets/${role}-database-url`, `postgresql://session_${role}:${password}@postgres:5432/session`)
  }
  await write('session/secrets/database-ca', await readFile(join(root, 'trust/postgres-ca.pem')))
  // Session reads its sealing key as 32 raw bytes.
  await write('session/secrets/sealing-key', randomBytes(32))
}

// What a test can say about the staged inputs. A finding names a file, never a value.
export function sessionStoreFindings(root) {
  const unsafe = files.filter(path => {
    const info = lstatSync(join(root, path), { throwIfNoEntry: false })
    return !info?.isFile() || (info.mode & 0o777) !== 0o600 || info.nlink !== 1
  })
  if (unsafe.length) return unsafe.map(path => path + ' is not an owner-only file')
  const read = path => readFileSync(join(root, path))
  const findings = []
  if (!read('session/secrets/database-ca').equals(read('trust/postgres-ca.pem'))) {
    findings.push('session/secrets/database-ca is not the database CA')
  }
  const key = read('session/secrets/sealing-key')
  if (key.length !== 32) findings.push('session/secrets/sealing-key is not 32 raw bytes')
  const secrets = [[key, ['session/secrets/sealing-key']], [key.toString('hex'), []]]
  for (const role of roles) {
    const passwordFile = `postgres/session-${role}-password`
    const urlFile = `session/secrets/${role}-database-url`
    const password = read(passwordFile).toString()
    if (!/^[0-9a-f]{64}$/u.test(password)) findings.push(passwordFile + ' is not a fresh hex password')
    if (read(urlFile).toString() !== `postgresql://session_${role}:${password}@postgres:5432/session`) {
      findings.push(`${urlFile} does not sign in as session_${role} to the session database`)
    }
    secrets.push([password, [passwordFile, urlFile]])
  }
  for (const file of readdirSync(root, { recursive: true })) {
    if (!lstatSync(join(root, file)).isFile()) continue
    const bytes = read(file)
    for (const [secret, homes] of secrets) {
      if (!homes.includes(file) && bytes.includes(secret)) findings.push(file + ' copies a Session database secret')
    }
  }
  return findings
}
