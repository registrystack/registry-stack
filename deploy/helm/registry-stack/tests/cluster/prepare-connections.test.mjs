import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { businessStreamNames } from '../../../../examples/business-registration/tests/service-bundle.mjs'

const digest = text => 'sha256:' + createHash('sha256').update(text).digest('hex')
const example = new URL('../../../../../products/platform/examples/service-previews/business-registration/', import.meta.url)

// Run the staged TypeScript with synthetic drivers. Neither probe opens a socket.
async function loadProof(directory) {
  const drivers = pathToFileURL(join(directory, 'drivers.mjs'))
  await writeFile(drivers, `
    import { EventEmitter } from 'node:events'
    export default function postgres(connection) {
      const error = connection.ssl?.checkServerIdentity()
      if (error) throw error
      return connection.sql
    }
    export function checkServerIdentity() {
      return Object.assign(new Error('Wrong name'), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' })
    }
    export function connect() {
      const socket = new EventEmitter()
      socket.authorized = true
      socket.destroy = () => socket.removeAllListeners()
      queueMicrotask(() => socket.emit('secureConnect'))
      return socket
    }
  `)
  const hooks = registerHooks({
    resolve(name, context, next) {
      if (name === 'postgres' || name === 'node:tls') return { url: drivers.href, shortCircuit: true }
      return next(name, context)
    },
  })
  try {
    return await import(pathToFileURL(join(directory, 'connection-proof.ts')))
  } finally {
    hooks.deregister()
  }
}

test('stage the provided journal migration and proof beside the mapped ledger and TCP issuer', async t => {
  const preview = await mkdtemp(join(tmpdir(), 'chart-connections-'))
  t.after(() => rm(preview, { recursive: true }))
  const directory = join(preview, 'functions', 'register-business')
  await mkdir(directory, { recursive: true })
  const entry = join(directory, 'index.ts')
  await copyFile(new URL('functions/register-business/index.ts', example), entry)

  // Use the JSON subset of YAML to exercise the staging command without installing a parser.
  const yaml = join(preview, 'yaml.mjs')
  await writeFile(yaml, 'export const { parse, stringify } = JSON\n')
  const service = JSON.stringify({ service: { publicService: 'register-business' }, functions: { 'register-business': {} } })
  const session = join(preview, 'session.yaml')
  const ca = join(preview, 'ca.pem')
  const servicePath = join(preview, 'service.yaml')
  const changed = service + '\n'
  await writeFile(servicePath, changed)
  await writeFile(join(preview, 'dev.yaml'), '{}')
  await writeFile(session, JSON.stringify({ functions: { declarationDigest: digest(service) } }))
  await writeFile(ca, '-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----\n')
  const prepare = () => execFileSync(process.execPath,
    [join(import.meta.dirname, 'prepare-connections.mjs'), yaml, preview, session, ca], { stdio: 'pipe' })
  assert.throws(prepare, error => {
    assert.equal(error.status, 1)
    assert.ok(error.stderr.includes(digest(service)))
    assert.ok(error.stderr.includes(digest(changed)))
    return true
  })
  assert.deepEqual(await readdir(join(preview, 'functions')), ['register-business'])
  await writeFile(servicePath, service)
  prepare()

  const staged = await readFile(servicePath, 'utf8')
  const { connections, functions } = JSON.parse(staged)
  assert.deepEqual(connections, {
    ledger: { kind: 'postgres' },
    issuer: { kind: 'tcp' },
    journal: { kind: 'postgres', migrations: 'migrations/journal' },
  })
  assert.deepEqual(functions['register-business'].connections, ['ledger', 'issuer', 'journal'])
  assert.equal(businessStreamNames.length, 9)
  assert.deepEqual(Object.keys(functions), ['register-business', ...businessStreamNames])
  for (const name of businessStreamNames) {
    assert.deepEqual(functions[name].callers, { page: { roles: ['registrar'] } }, name)
    const handler = await readFile(join(preview, 'functions', name, 'index.ts'), 'utf8')
    assert.ok(handler.includes(`defineFunction('${name}',`), name)
  }
  assert.equal(JSON.parse(await readFile(session, 'utf8')).functions.declarationDigest, digest(staged))
  assert.deepEqual(Object.keys(JSON.parse(await readFile(join(preview, 'dev.yaml'), 'utf8')).connections), ['issuer'])

  const migrations = join(preview, connections.journal.migrations)
  assert.deepEqual(await readdir(migrations), ['0001_connection_proof.sql'])
  const sql = await readFile(join(migrations, '0001_connection_proof.sql'), 'utf8')
  assert.match(sql, /create table public\.connection_proof/iu)
  assert.match(sql, /id uuid primary key default gen_random_uuid\(\)/iu)
  assert.match(sql, /role_name text not null,\s+database_name text not null/iu)
  assert.match(await readFile(entry, 'utf8'), /checkConnections\(ctx\.connections\)/u)

  const { checkConnections } = await loadProof(directory)
  const ledger = { host: 'ledger', sql: () => [{ verified: true }] }
  ledger.sql.end = t.mock.fn()
  const issuer = { host: 'issuer' }
  const journal = { sql: t.mock.fn(() => ({ count: 1 })) }
  journal.sql.end = t.mock.fn()
  const result = await checkConnections({ ledger, issuer, journal })
  assert.deepEqual(await result.json(), { postgresTls: true, wrongIdentityRefused: true, tcpTls: true })
  const [query] = journal.sql.mock.calls[0].arguments[0]
  assert.match(query, /insert into public\.connection_proof \(role_name, database_name\)/iu)
  assert.match(query, /select current_user, current_database\(\)\s+from pg_stat_ssl where pid = pg_backend_pid\(\) and ssl/iu)
  const suffix = createHash('sha256').update('register-business/journal').digest('hex').slice(0, 16)
  assert.ok(query.includes(`current_user = 'rw_register_business_journal_${suffix}'`))
  assert.ok(query.includes(`current_database() = 'db_register_business_journal_${suffix}'`))
  assert.equal(journal.sql.end.mock.callCount(), 1)

  journal.sql.mock.mockImplementation(() => ({ count: 0 }))
  await assert.rejects(checkConnections({ ledger, issuer, journal }), /Expected the provided journal identity over TLS/u)
  assert.equal(journal.sql.end.mock.callCount(), 2)
})
