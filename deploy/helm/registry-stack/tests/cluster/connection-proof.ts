// This function is added only to the cluster smoke's staged preview.
import { once } from 'node:events'
import { checkServerIdentity, connect, type PeerCertificate } from 'node:tls'
import type { PostgresConnection, TcpConnection } from '@registrystack/client/functions'
import postgres from 'postgres'

type Connections = {
  readonly ledger: PostgresConnection
  readonly issuer: TcpConnection
  readonly journal: PostgresConnection
}

async function verifyEncryptedSession(sql: postgres.Sql) {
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

async function writeJournalProof(journal: PostgresConnection) {
  const sql = postgres(journal)
  try {
    // Pin the names for register-business/journal independently of the mounted connection.
    const result = await sql`
      insert into public.connection_proof (role_name, database_name)
      select current_user, current_database()
      from pg_stat_ssl where pid = pg_backend_pid() and ssl
        and current_user = 'rw_register_business_journal_bf01c949850a2372'
        and current_database() = 'db_register_business_journal_bf01c949850a2372'
    `
    if (result.count !== 1) throw new Error('Expected the provided journal identity over TLS.')
  } finally {
    await sql.end({ timeout: 1 })
  }
}

export async function checkConnections({ ledger, issuer, journal }: Connections) {
  if (ledger.host === issuer.host) throw new Error('Expected separate connection endpoints.')
  const postgresTls = await verifyEncryptedSession(postgres(ledger))
  await writeJournalProof(journal)

  let wrongIdentityRefused = false
  const wrongIdentity: PostgresConnection = {
    ...ledger,
    ssl: {
      ...ledger.ssl,
      checkServerIdentity: (_host, certificate) =>
        checkServerIdentity('wrong.example.test', certificate as PeerCertificate),
    },
  }
  try {
    await verifyEncryptedSession(postgres(wrongIdentity))
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ERR_TLS_CERT_ALTNAME_INVALID') throw error
    wrongIdentityRefused = true
  }

  // TCP connections carry host and port only; the author supplies TLS trust for the issuer probe.
  const socket = connect({
    host: issuer.host, port: issuer.port, servername: 'identity.reference.test',
    ca: tcpIssuerCa, rejectUnauthorized: true,
  })
  try {
    await once(socket, 'secureConnect', { signal: AbortSignal.timeout(3500) })
    return Response.json({ postgresTls, wrongIdentityRefused, tcpTls: socket.authorized })
  } finally {
    socket.destroy()
  }
}
