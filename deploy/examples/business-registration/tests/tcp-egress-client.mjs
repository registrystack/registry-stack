import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { connect } from 'node:net'
import pg from 'pg'

assert.throws(() => readFileSync('/tls/pg-key.pem'), { code: 'ENOENT' },
  'the PostgreSQL client receives only the public certificate')

const refused = await fetch('http://blocked.private.test/', { signal: AbortSignal.timeout(3_000) })
assert.equal(refused.status, 403, 'an unnamed private host is refused by the HTTP proxy')
await refused.body.cancel()

for (const [host, port] of [['10.205.14.20', 80], ['10.205.14.21', 5432]]) {
  await assert.rejects(() => new Promise((resolve, reject) => {
    const socket = connect({ host, port, timeout: 2_000 })
    socket.once('connect', () => { socket.end(); resolve() })
    socket.once('error', reject)
    socket.once('timeout', () => { socket.destroy(); reject(new Error('Connection timed out.')) })
  }), 'private IPs are unreachable by direct connection')
}

const pool = new pg.Pool({
  host: 'db.example.test', port: 5432, user: 'postgres', database: 'postgres',
  ssl: { ca: readFileSync('/tls/pg-cert.pem'), rejectUnauthorized: true },
  connectionTimeoutMillis: 3_000, query_timeout: 3_000,
})
try {
  const { rows } = await pool.query('SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()')
  assert.deepEqual(rows, [{ ssl: true }])
  process.stdout.write('named PostgreSQL relay passed with verified TLS\n')
} finally {
  await pool.end()
}
