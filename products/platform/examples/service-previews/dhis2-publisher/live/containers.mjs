// Disposable, digest-pinned target. Never accept a caller-supplied server.
import { randomBytes } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { setTimeout as delay } from 'node:timers/promises'

const core = 'dhis2/core:2.42.7.1@sha256:75817294d750094521e7b3ed3b0a7208220fd1de00a4b60a4ec3e54a8d5736e4'
const postgis = 'postgis/postgis:18-3.6@sha256:4a43e3c3e5d55b9208240fc71db543b79c638766280c625a425bd0a2390989c4'

function docker(args, env = {}) {
  const result = spawnSync('docker', args, { env: { ...process.env, ...env }, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 })
  if (result.status !== 0) throw new Error('docker ' + args[0] + ' failed, status ' + result.status)
  return result.stdout.trim() + result.stderr.trim()
}

export async function target(t) {
  const name = 'dhis2-publisher-test-' + randomBytes(6).toString('hex')
  const db = name + '-db'
  const network = name + '-net'
  const env = { POSTGRES_PASSWORD: randomBytes(32).toString('hex') }
  docker(['network', 'create', network])
  const containers = []
  t.after(() => {
    try {
      if (containers.length) docker(['rm', '-fv', ...containers])
    } finally {
      docker(['network', 'rm', network])
    }
  })
  docker(['run', '-d', '--name', db, '--memory', '768m', '--cpus', '2', '--network', network, '--network-alias', 'db',
    '-e', 'POSTGRES_USER=dhis', '-e', 'POSTGRES_PASSWORD', postgis], env)
  containers.push(db)
  const config = [
    'connection.dialect = org.hibernate.dialect.PostgreSQLDialect',
    'connection.driver_class = org.postgresql.Driver',
    'connection.url = jdbc:postgresql://db/dhis',
    'connection.username = dhis',
  ].join('\n')
  docker(['run', '-d', '--name', name, '--memory', '3g', '--cpus', '4', '--network', network, '-p', '127.0.0.1::8080',
    '-e', 'POSTGRES_PASSWORD', '-e', 'JAVA_TOOL_OPTIONS=-Xmx1600m -XX:ActiveProcessorCount=2', core,
    'sh', '-ec', `umask 077
    printf '%s\\n' '${config}' "connection.password = $POSTGRES_PASSWORD" > /opt/dhis2/dhis.conf
    unset POSTGRES_PASSWORD
    exec catalina.sh run`], env)
  containers.push(name)
  const port = docker(['port', name, '8080/tcp'])
  if (!/^127\.0\.0\.1:[0-9]+$/u.test(port)) throw new Error('Expected only a loopback listener')
  const origin = 'http://' + port
  for (let attempt = 0; attempt < 150; attempt++) {
    await delay(2000)
    const response = await fetch(origin + '/api/ping', { signal: AbortSignal.timeout(3000), redirect: 'manual' })
      .catch(error => {
        if (error instanceof TypeError || error.name === 'TimeoutError') return null
        throw error
      })
    await response?.body?.cancel()
    if (response?.ok || response?.status === 401) {
      return { origin, logs: () => containers.map(container => docker(['logs', container])).join('\n') }
    }
  }
  throw new Error('DHIS2 startup deadline exceeded')
}
