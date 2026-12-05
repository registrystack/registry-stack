import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { connect } from 'node:net'
import { checkServerIdentity } from 'node:tls'
import pg from 'pg'

assert.throws(() => readFileSync('/tls/pg-key.pem'), { code: 'ENOENT' },
  'the PostgreSQL client receives only the public certificate')

for (const target of ['blocked.private.test', '169.254.169.254']) {
  const refused = await fetch('http://' + target + '/', { signal: AbortSignal.timeout(3_000) })
  assert.equal(refused.status, 403, 'the HTTP proxy refuses ' + target)
  await refused.body.cancel()
}

const dial = (host, port) => new Promise((resolve, reject) => {
  const socket = connect({ host, port, timeout: 2_000 })
  socket.once('connect', () => { socket.end(); resolve() })
  socket.once('error', reject)
  socket.once('timeout', () => { socket.destroy(); reject(new Error('Connection timed out.')) })
})
for (const [host, port] of [
  ['10.205.14.20', 80], ['10.205.14.21', 5432], ['169.254.169.254', 80],
  ['connection-ledger', 80],
]) {
  await assert.rejects(() => dial(host, port), 'no route to ' + host + ':' + port)
}

const poolFor = servername => new pg.Pool({
  host: 'connection-ledger', port: 15432, user: 'postgres', database: 'postgres',
  ssl: { ca: readFileSync('/tls/pg-cert.pem'), rejectUnauthorized: true,
    checkServerIdentity: (_, cert) => checkServerIdentity(servername, cert) },
  connectionTimeoutMillis: 3_000, query_timeout: 3_000,
})
const wrongName = poolFor('other.example.test')
try {
  await assert.rejects(() => wrongName.query('SELECT 1'), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' })
} finally {
  await wrongName.end()
}
const pool = poolFor('db.example.test')
try {
  const { rows } = await pool.query('SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()')
  assert.deepEqual(rows, [{ ssl: true }])
  process.stdout.write('named PostgreSQL relay passed with verified TLS\n')
} finally {
  await pool.end()
}
