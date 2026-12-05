// This function is added only to the cluster smoke's staged preview.
import { once } from 'node:events'
import { connect } from 'node:tls'
import postgres from 'postgres'

type Connections = { ledger: string; issuer: { host: string; port: number } }

async function query(url: string, servername: string) {
  const sql = postgres(url, {
    max: 1, connect_timeout: 3, fetch_types: false,
    ssl: { ca: upstreamCa, servername, rejectUnauthorized: true },
  })
  try {
    const [result] = await sql`
      select ssl and current_user = 'chart_connection' and current_database() = 'chart_connection' as verified
      from pg_stat_ssl where pid = pg_backend_pid()
    `
    return result?.verified === true
  } finally {
    await sql.end({ timeout: 1 })
  }
}

export async function checkConnections({ ledger, issuer }: Connections) {
  if (new URL(ledger).hostname === issuer.host) throw new Error('Expected separate connection endpoints.')
  const postgresTls = await query(ledger, 'postgres')
  let wrongIdentityRefused = false
  try {
    await query(ledger, 'wrong.example.test')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ERR_TLS_CERT_ALTNAME_INVALID') throw error
    wrongIdentityRefused = true
  }

  const socket = connect({
    host: issuer.host, port: issuer.port, servername: 'identity.reference.test',
    ca: upstreamCa, rejectUnauthorized: true,
  })
  try {
    await once(socket, 'secureConnect', { signal: AbortSignal.timeout(3500) })
    return Response.json({ postgresTls, wrongIdentityRefused, tcpTls: socket.authorized })
  } finally {
    socket.destroy()
  }
}
