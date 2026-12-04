import { readFileSync, writeFileSync,
  openSync, closeSync, fstatSync, writeSync, fsyncSync, constants } from 'node:fs'
import { createServer, request } from 'node:https'
import { checkServerIdentity } from 'node:tls'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { classifyBrowserRequest, isBrowserEdgeEvent } from './browser-authorization.mjs'

export const browserEvidenceHeader = 'x-registry-reference-request-id'
export const browserEvidenceFilename = 'browser-authorization.jsonl'
export const maxBrowserEvidenceRows = 2048

export function createBrowserHeaderRecorder(path) {
  const counts = { app: 0, issuer: 0 }
  let identity, size = 0, rows = 0, failed = false
  function append(record) {
    let fd
    try {
      if (failed) throw new Error()
      try {
        fd = openSync(path, constants.O_WRONLY | constants.O_APPEND | constants.O_NOFOLLOW | constants.O_NONBLOCK)
      } catch (error) {
        if (!identity && error.code === 'ENOENT') return null
        throw new Error()
      }
      const stat = fstatSync(fd)
      if (!stat.isFile() || (stat.mode & 0o777) !== 0o600 || stat.uid !== process.getuid() ||
          stat.size !== size || (identity && identity !== `${stat.dev}:${stat.ino}`)) throw new Error()
      identity = `${stat.dev}:${stat.ino}`
      const row = `${JSON.stringify(record)}\n`
      if (writeSync(fd, row) !== Buffer.byteLength(row)) throw new Error()
      fsyncSync(fd)
      size += Buffer.byteLength(row)
      return true
    } catch {
      failed = true
      throw new Error('Browser edge evidence failed.')
    } finally {
      if (fd !== undefined) {
        try { closeSync(fd) } catch {
          failed = true
          throw new Error('Browser edge evidence failed.')
        }
      }
    }
  }
  return (scope, rawHeaders, target, method) => {
    try {
      if (failed || !Object.hasOwn(counts, scope) || !Array.isArray(rawHeaders) || rawHeaders.length % 2
        || rows >= maxBrowserEvidenceRows) throw new Error()
      // Inspect original names, including an empty field, before any forwarding.
      const headerNames = []
      for (let index = 0; index < rawHeaders.length; index += 2) {
        if (rawHeaders[index].toLowerCase() === 'authorization') {
          headerNames.push('authorization')
          break
        }
      }
      const id = `${scope}-${counts[scope] + 1}`
      const request = classifyBrowserRequest(scope, target, method)
      if (!append({ id, headerNames, ...request })) return null
      counts[scope]++
      rows++
      return {
        id,
        ...request,
        note(event) {
          if (!isBrowserEdgeEvent(event)) {
            failed = true
            throw new Error('Browser edge evidence failed.')
          }
          append({ id, event })
        },
      }
    } catch {
      failed = true
      throw new Error('Browser edge evidence failed.')
    }
  }
}

function mappedPort(value) {
  // Compose's port output is accepted only for an ephemeral IPv4 loopback binding.
  const match = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(value)
  const port = match && Number(match[1])
  if (!port || port > 65535 || port === 8443 || port === 9443) throw new Error('Browser edge mapping refused.')
  return port
}

export async function startBrowserEdge(config, upstreamPorts, listenPorts, onFailure) {
  const record = createBrowserHeaderRecorder(join(config, browserEvidenceFilename))
  const ca = readFileSync(join(config, 'trust/https-ca.pem'))
  const servers = []
  const sockets = new Set()
  let failed = false
  let closing
  const close = () => {
    if (!closing) {
      for (const socket of sockets) socket.destroy()
      const closures = servers.map(server => new Promise((resolve, reject) => {
        server.close(error => {
          if (error) reject(error)
          else resolve()
        })
      }))
      closing = Promise.allSettled(closures).then(results => {
        if (results.some(result => result.status === 'rejected')) {
          throw new Error('Browser edge did not shut down cleanly.')
        }
      })
    }
    return closing
  }
  const fail = () => {
    if (failed) return
    failed = true
    void close().then(onFailure, onFailure)
  }
  try {
    for (const [index, scope] of ['app', 'issuer'].entries()) {
      const server = createServer({
        key: readFileSync(join(config, `${scope}-tls`, `${scope}.key`)),
        cert: readFileSync(join(config, `${scope}-tls`, `${scope}.crt`)),
        minVersion: 'TLSv1.2',
        maxHeaderSize: 16 * 1024,
      }, (incoming, outgoing) => {
        let evidence
        try {
          evidence = record(scope, incoming.rawHeaders, incoming.url, incoming.method)
        } catch {
          incoming.destroy()
          outgoing.destroy()
          fail()
          return
        }
        const id = evidence?.id
        const note = event => {
          try {
            evidence?.note(event)
            return true
          } catch {
            fail()
            return false
          }
        }
        if (id) {
          outgoing.once('finish', () => note('downstreamFinished'))
          outgoing.once('close', () => note('downstreamClosed'))
        }
        const upstream = request({
          hostname: '127.0.0.1', port: upstreamPorts[index], ca, rejectUnauthorized: true,
          servername: scope === 'issuer' ? 'identity.reference.test' : '',
          checkServerIdentity: (_, cert) => checkServerIdentity(scope === 'issuer' ? 'identity.reference.test' : '127.0.0.1', cert),
          method: incoming.method, path: incoming.url, headers: incoming.headers,
          agent: false,
        }, response => {
          response.on('error', fail)
          if (!note('upstreamHeaders')) return
          const headers = []
          for (let n = 0; n < response.rawHeaders.length; n += 2) {
            const name = response.rawHeaders[n].toLowerCase()
            if (name === browserEvidenceHeader || (id && name === 'cache-control')) continue
            headers.push(response.rawHeaders[n], response.rawHeaders[n + 1])
          }
          if (id) headers.push(browserEvidenceHeader, id, 'cache-control', 'no-store')
          outgoing.writeHead(response.statusCode, response.statusMessage, headers)
          // The issuer can navigate away while its metadata body is still in flight.
          // Send the recorded response ID as soon as the upstream headers arrive.
          if (evidence?.route === 'flow-meta' && evidence.method === 'GET') outgoing.flushHeaders()
          response.pipe(outgoing)
        })
        upstream.on('socket', socket => {
          sockets.add(socket)
          socket.on('close', () => sockets.delete(socket))
        })
        upstream.on('error', fail)
        incoming.on('aborted', () => upstream.destroy())
        incoming.on('error', fail)
        outgoing.on('error', fail)
        incoming.pipe(upstream)
      })
      // Bound the bytes at the parser rather than truncating an accepted header list.
      server.maxHeadersCount = 0
      servers.push(server)
      server.on('connection', socket => {
        sockets.add(socket)
        socket.on('close', () => sockets.delete(socket))
      })
      await new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(listenPorts[index], '127.0.0.1', resolve)
      })
      server.on('error', fail)
    }
    return { servers, close, get failed() { return failed } }
  } catch {
    await close()
    throw new Error('Browser edge startup failed.')
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // Event callbacks must never surface request headers or filesystem values.
  for (const event of ['uncaughtException', 'unhandledRejection']) process.on(event, () => {
    process.stderr.write('Browser edge failed.\n')
    process.exit(1)
  })
  try {
    const [config, app, issuer, ready] = process.argv.slice(2)
    if (process.argv.length !== 6 || !config.startsWith('/') || !ready.startsWith('/')) throw new Error()
    const ports = [mappedPort(app), mappedPort(issuer)]
    if (ports[0] === ports[1]) throw new Error()
    const edge = await startBrowserEdge(config, ports, [8443, 9443], () => {
      process.stderr.write('Browser edge failed.\n')
      process.exit(1)
    })
    writeFileSync(ready, '', { flag: 'wx', mode: 0o600 })
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, async () => {
      try {
        await edge.close()
        process.exit(edge.failed ? 1 : 0)
      } catch {
        process.stderr.write('Browser edge shutdown failed.\n')
        process.exit(1)
      }
    })
  } catch {
    process.stderr.write('Browser edge startup refused.\n')
    process.exit(1)
  }
}
