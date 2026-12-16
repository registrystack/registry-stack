// Add the connection proof and stream fixtures to the staged preview and bind Session to its declaration.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { stageStreamFunctions } from '../../../../examples/business-registration/tests/service-bundle.mjs'

// TCP connections carry host and port only; the Postgres probes get their CA through ctx.connections.
function embedTcpIssuerCa(fixture, tcpIssuerCaPem) {
  assert.ok(tcpIssuerCaPem.includes('BEGIN CERTIFICATE'), 'Expected a PEM CA certificate for the TCP issuer probe.')
  return fixture + '\nconst tcpIssuerCa = ' + JSON.stringify(tcpIssuerCaPem) + '\n'
}

const [yaml, preview, sessionPath, tcpIssuerCaPath] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const digest = source => 'sha256:' + createHash('sha256').update(source).digest('hex')
const servicePath = join(preview, 'service.yaml')
const serviceSource = await readFile(servicePath, 'utf8')
const service = parse(serviceSource)
const session = parse(await readFile(sessionPath, 'utf8'))
assert.equal(session.functions.declarationDigest, digest(serviceSource))
assert.equal(service.connections, undefined)
service.connections = {
  ledger: { kind: 'postgres' },
  issuer: { kind: 'tcp' },
  journal: { kind: 'postgres', migrations: 'migrations/journal' },
}
service.functions['register-business'].connections = Object.keys(service.connections)
const migrations = join(preview, service.connections.journal.migrations)
await mkdir(migrations, { recursive: true })
await writeFile(join(migrations, '0001_connection_proof.sql'), `create table public.connection_proof (
  id uuid primary key default gen_random_uuid(),
  role_name text not null,
  database_name text not null
);
`, { flag: 'wx' })
await stageStreamFunctions(preview, service)
const updated = stringify(service)
session.functions.declarationDigest = digest(updated)
await writeFile(servicePath, updated)
await writeFile(sessionPath, stringify(session))

// The preview planner validates its TCP mappings even when export starts no service.
const devPath = join(preview, 'dev.yaml')
const dev = parse(await readFile(devPath, 'utf8'))
assert.equal(dev.connections, undefined)
dev.connections = { issuer: { host: 'identity.reference.test', port: 9443 } }
await writeFile(devPath, stringify(dev))

const directory = join(preview, 'functions', 'register-business')
const entry = join(directory, 'index.ts')
const source = await readFile(entry, 'utf8')
const anchor = '  const { businesses } = ctx.asCaller'
assert.equal(source.split(anchor).length, 2, 'Find the proof insertion point in the staged handler.')
await writeFile(entry, "import { checkConnections } from './connection-proof.js'\n" + source.replace(anchor,
  "  if (new URL(request.url).searchParams.get('connections-proof') === '1') return checkConnections(ctx.connections)\n" + anchor))
const fixture = await readFile(new URL('connection-proof.ts', import.meta.url), 'utf8')
const tcpIssuerCa = await readFile(tcpIssuerCaPath, 'utf8')
await writeFile(join(directory, 'connection-proof.ts'), embedTcpIssuerCa(fixture, tcpIssuerCa), { flag: 'wx' })
