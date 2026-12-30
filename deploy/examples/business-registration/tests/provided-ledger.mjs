import childProcess from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import fs from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import { parseManifestConnections } from '../migrations.mjs'
import { appendLedgerPassword, checkLedgerOutput } from './ledger-logs.mjs'

// A liveness bound on one Docker or tool call. A busy runner can hold one for many seconds.
const commandMilliseconds = 60_000

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

function ledgerDocker(passwords) {
  return (args, input) => {
    const result = childProcess.spawnSync('docker', args, { input, encoding: 'utf8', timeout: commandMilliseconds })
    checkLedgerOutput(passwords, result)
    return result.stdout.trim()
  }
}

function verifyProvision(docker, composeArgs, applicationContainer, blocks, since, previousApplication) {
  const postgres = docker([...composeArgs, 'ps', '--quiet', 'postgres'])
  const ids = docker([...composeArgs, 'ps', '--all', '--quiet', 'connections-provision']).split(/\s+/u)
  if (![postgres, ...ids, applicationContainer].every(id => /^[0-9a-f]{12,64}$/u.test(id))) {
    throw new Error('Missing ledger container.')
  }
  // Keep the sibling one-off for log scans, but never accept it as the deploy.
  const labels = docker(['inspect', '--format', '{{index .Config.Labels "com.docker.compose.oneoff"}}', ...ids]).split('\n')
  const main = ids.filter((_, index) => labels[index]?.toLowerCase() === 'false')
  if (main.length !== 1) throw new Error('Expected one ledger provisioner.')
  const [provisioner] = main

  // Bound the one-shot to this startup and exclude earlier runs in the same container.
  const format = '{{.State.Status}} {{.State.ExitCode}} {{.State.StartedAt}} {{.State.FinishedAt}}'
  const states = docker(['inspect', '--format', format, postgres, provisioner, applicationContainer])
    .split('\n').map(line => line.split(' '))
  const [[pgStatus,, postgresStart], [status, code, started, finished], [appStatus,, applicationStart]] = states
  const postgresTime = Date.parse(postgresStart)
  const start = Date.parse(started)
  const finish = Date.parse(finished)
  const applicationTime = Date.parse(applicationStart)
  const creation = since === undefined
  const current = creation ? finish <= applicationTime : start >= since
  if (status !== 'exited' || code !== '0' || !(postgresTime <= start && start <= finish && current)) {
    throw new Error('Missing successful provisioner exit.')
  }
  // Ordinary repeats can keep the host running. Restore starts PostgreSQL and a replacement host.
  if (previousApplication !== undefined && !(pgStatus === 'running' && postgresTime >= since
    && appStatus === 'running' && applicationContainer !== previousApplication && finish < applicationTime)) {
    throw new Error('Expected a fresh deployment of the restored ledger.')
  }
  // hosted-service-provision writes its human report to stdout.
  const report = docker(['logs', '--since', started, provisioner])
  verifyReport(report, blocks, creation)
  return finish
}

// One block per provisioned database, in the provisioner's byte order of names.
function verifyReport(report, blocks, creation) {
  const outcome = creation ? 'created' : 'present'
  const passwordStep = creation ? '' : 'applied  role.password\n'
  const expected = blocks.map(({ connection, database, role }) => `${connection === '_store' ? 'store' : 'connection ' + connection}
${outcome}  role.function
${passwordStep}${outcome}  database.create
applied  database.mark
applied  database.revoke-public
applied  database.grant-connect
applied  database.allow-connections
applied  schema.public
database: ${database}
role: ${role}`).join('\n')
  if (report !== expected) throw new Error('Unexpected provisioner report.')
}

// Run a fresh client beside the host. Both application images have pg in /app.
// The probe reads the mounted password. For rotation, reserve stdin for the old password.
function probeLedger(docker, applicationContainer, database, role, body, previousPassword) {
  const script = `
    const { readFileSync } = require('node:fs')
    const { checkServerIdentity } = require('node:tls')
    const { Client } = require('pg')
    async function read() {
      const { database, role } = ${JSON.stringify({ database, role })}
      const { user, password } = JSON.parse(readFileSync('/run/secrets/functions/connection-ledger', 'utf8'))
      if (user !== role || !password) throw new Error('Missing ledger credential.')
      const connectTo = (target, secret = password) => new Client({
        host: 'connection-ledger', port: 15432, database: target, user, password: secret,
        ssl: { ca: readFileSync('/run/secrets/functions/connection-ledger-ca.pem'), rejectUnauthorized: true,
          checkServerIdentity: (_, cert) => checkServerIdentity('postgres', cert) },
        connectionTimeoutMillis: 3000, query_timeout: 3000,
      })
      const client = connectTo(database)
      try {
        await client.connect()
        ${body}
      } finally {
        await client.end()
      }
    }
    read().catch(() => { process.exitCode = 1 })
  `
  const args = ['exec', '-i', '--workdir', '/app', applicationContainer, '/usr/local/bin/node', '--input-type=commonjs']
  if (previousPassword !== undefined) return docker([...args, '-e', script], previousPassword)
  return docker([...args, '-'], script)
}

function verifyOldPasswordRefused(docker, container, database, role, previousPassword) {
  const result = probeLedger(docker, container, database, role, `
    const previous = readFileSync(0, 'utf8')
    if (!previous || previous === password) throw new Error('Expected a rotated password.')
    const other = connectTo(database, previous)
    try {
      await other.connect()
      throw new Error('Unexpected login.')
    } catch (error) {
      if (error.code !== '28P01') throw error
    } finally {
      await other.end()
    }
    process.stdout.write('ok')
  `, previousPassword)
  if (result !== 'ok') throw new Error('Missing authentication result.')
}

function fixtureProject(config, composeArgs, bundle) {
  // Only the disposable BReg runner stages this input and its companion bundle.
  const scratch = dirname(config)
  const project = composeArgs[composeArgs.indexOf('--project-name') + 1]
  if (!/^reference-breg-[0-9a-f]{16}$/u.test(project) || config !== join(scratch, 'input') || bundle !== join(scratch, 'bundle')) {
    throw new Error('Expected the disposable BReg fixture.')
  }
  return project
}

// Keep the rollout pins in the proof process, independently of the files it restores.
const stagedRollouts = new WeakMap()
const connectionSecrets = ['connections-admin/admin-database-url', 'connection-credentials/connection-ledger']
const connectionInputs = ['connections.yaml', 'connections.compose.json', 'trust/postgres-ca.pem', ...connectionSecrets]

// An archive can agree with its extraction even if it saved a different password.
function connectionPins(config) {
  return connectionInputs.map(name => {
    const path = join(config, name)
    const info = fs.lstatSync(path)
    if (!info.isFile() || (connectionSecrets.includes(name) && (info.mode & 0o077) !== 0)) {
      throw new Error('Expected private ledger inputs.')
    }
    return [info.mode, info.uid, info.gid, sha256(fs.readFileSync(path))]
  })
}

// Switch the shared Compose arguments in the door proof only. The runner still
// needs the first export for its browser receipt and independent exit trap.
export function stageLedgerRollout({ config, composeArgs, bundle, rolloutDigest, env }) {
  try {
    fixtureProject(config, composeArgs, bundle)
    const scratch = dirname(config)
    const candidate = composeArgs.some(path => path.endsWith('/candidate-host.compose.yaml'))
    const paths = {
      REFERENCE_CONFIG: config,
      REFERENCE_ARTIFACTS: join(scratch, 'artifacts'),
      REGISTRY_FUNCTIONS_BUNDLE: join(scratch, 'rollout-bundle'),
    }
    if (candidate) {
      paths.REFERENCE_HOST = join(scratch, 'host')
      paths.CANDIDATE_BREG_ADMIN_DIR = join(config, 'breg/admin')
    }
    for (const [key, path] of Object.entries(paths)) {
      if (env[key] !== path || !fs.lstatSync(path).isDirectory()) throw new Error('Missing fixture directory.')
    }
    const pins = connectionPins(config)
    const overlay = JSON.parse(fs.readFileSync(join(config, 'connections.compose.json'), 'utf8'))
    const pin = overlay.services.application.environment.REGISTRY_FUNCTIONS_MANIFEST_SHA256
    const manifest = join(paths.REGISTRY_FUNCTIONS_BUNDLE, 'manifest.json')
    if (pin !== sha256(fs.readFileSync(manifest))) {
      throw new Error('The active manifest differs from the provided overlay.')
    }
    if (composeArgs[1] !== '--env-file' || composeArgs[2] !== '/dev/null' || /['\r\n]/u.test(scratch)
      || !/^\d+$/u.test(env.REFERENCE_UID) || !/^\d+$/u.test(env.REFERENCE_GID)
      || !/^sha256:[a-f0-9]{64}$/u.test(env.REFERENCE_SESSION_DIGEST)) throw new Error('Invalid Compose input.')
    const inputs = {
      ...paths, REFERENCE_UID: env.REFERENCE_UID, REFERENCE_GID: env.REFERENCE_GID,
      REFERENCE_SESSION_DIGEST: env.REFERENCE_SESSION_DIGEST, REGISTRY_FUNCTIONS_BUNDLE_SHA256: rolloutDigest,
    }
    if (candidate) {
      if (!/^ghcr\.io\/registrystack\/registry-service-runtime-candidate@sha256:[a-f0-9]{64}$/u.test(env.CANDIDATE_BREG_IMAGE)
        || !/^ghcr\.io\/registrystack\/registry-service-tools-candidate@sha256:[a-f0-9]{64}$/u.test(env.CANDIDATE_TOOLS_IMAGE)
        || env.CANDIDATE_SESSION_IMAGE !== 'ghcr.io/registrystack/registry-session-candidate@' + env.REFERENCE_SESSION_DIGEST) {
        throw new Error('Missing candidate image.')
      }
      inputs.CANDIDATE_BREG_IMAGE = env.CANDIDATE_BREG_IMAGE
      inputs.CANDIDATE_TOOLS_IMAGE = env.CANDIDATE_TOOLS_IMAGE
      inputs.CANDIDATE_SESSION_IMAGE = env.CANDIDATE_SESSION_IMAGE
    }
    const file = join(scratch, 'reference.env')
    const contents = Object.entries(inputs).map(([key, value]) => `${key}='${value}'\n`).join('')
    fs.writeFileSync(file, contents, { flag: 'wx', mode: 0o600 })
    // Shell values take precedence over --env-file, including on later calls.
    for (const key of Object.keys(inputs)) delete env[key]
    composeArgs[2] = file
    stagedRollouts.set(composeArgs, () => composeArgs[2] === file
      && !Object.keys(inputs).some(key => Object.hasOwn(env, key))
      && fs.realpathSync(file) === file && fs.realpathSync(manifest) === manifest
      && fs.readFileSync(file, 'utf8') === contents && sha256(fs.readFileSync(manifest)) === pin
      && isDeepStrictEqual(connectionPins(config), pins))
  } catch {
    throw new Error('Could not stage the ledger rollout.')
  }
}

function renderLedger(config, bundle, mapping) {
  return childProcess.spawnSync('python3', ['-B', fileURLToPath(new URL('../render-connections.py', import.meta.url)),
    '--manifest', join(bundle, 'manifest.json'), '--mapping', mapping,
    '--credential-directory', join(config, 'connection-credentials')], { encoding: 'utf8', timeout: commandMilliseconds })
}

function ledgerPassword(path, role) {
  const { user, password } = JSON.parse(fs.readFileSync(path, 'utf8'))
  if (user !== role || !/^[A-Za-z0-9_-]{43}$/u.test(password)) throw new Error('Expected the generated ledger credential.')
  return password
}

function rotateCredential(config, composeArgs, bundle, role, passwords) {
  fixtureProject(config, composeArgs, bundle)
  const path = join(config, 'connection-credentials/connection-ledger')
  const password = ledgerPassword(path, role)
  passwords.add(password)
  fs.unlinkSync(path)
  const render = renderLedger(config, bundle, join(config, 'connections.yaml'))
  // The replacement can appear in the renderer's own output before the next log scan.
  try {
    const replacement = ledgerPassword(path, role)
    passwords.add(replacement)
    appendLedgerPassword(config, replacement)
  } finally {
    // A failed render may leave no replacement. Still compare against all known values.
    checkLedgerOutput(passwords, render)
  }
  // Only the generated file changes. Keep the same overlay for both Compose commands.
  if (render.stdout !== fs.readFileSync(join(config, 'connections.compose.json'), 'utf8')) {
    throw new Error('Could not render the same ledger overlay.')
  }
  return password
}

function readLedger(docker, applicationContainer, database, role, recordId) {
  return JSON.parse(probeLedger(docker, applicationContainer, database, role, `
    const markers = await client.query(
      'SELECT current_database() AS database, current_user AS role, record_id FROM public.registration_markers WHERE record_id = $1',
      [${JSON.stringify(recordId)}])
    const migrations = await client.query('SELECT version, name, sha256 FROM public.registry_migrations')
    process.stdout.write(JSON.stringify({ markers: markers.rows, migrations: migrations.rows }))
  `))
}

function functionNames(serviceId, connection) {
  // Derive the names from the export independently of the overlay and credentials.
  const qualified = serviceId + '/' + connection
  const stem = qualified.slice(0, 43).replace(/[^a-zA-Z0-9]/gu, '_') + '_' + sha256(qualified).slice(0, 16)
  return { database: 'db_' + stem, role: 'rw_' + stem }
}

const ledgerNames = serviceId => functionNames(serviceId, 'ledger')

// The fixture provides every postgres connection it declares, and a declared store.
export function provisionedDatabases(manifest) {
  const { connections } = parseManifestConnections(manifest.connections)
  const names = [...connections].filter(([, kind]) => kind === 'postgres').map(([name]) => name)
  if (manifest.store !== undefined) names.push('_store')
  return names.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
    .map(connection => ({ connection, ...functionNames(manifest.serviceId, connection) }))
}

const sibling = ledgerNames('sibling')
const siblingProvision = ['rstack-dev', 'hosted-service-provision', '--manifest', '/run/provision/manifest.json',
  '--provided', 'ledger', '--admin-url-file', '/run/provision/admin-database-url',
  '--ca-file', '/run/provision/postgres-ca.pem', '--credential-directory', '/run/provision/credentials']
const siblingCredential = 'connection-sibling.json'
const volumeNames = ['postgres-data', 'issuer-certs', 'issuer-secrets']
const archiveNames = [...volumeNames, 'reference-config', 'outside-inputs'].map(name => name + '.tgz')
const archiveImage = 'ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8'
const archiveRun = ['run', '--rm', '--pull', 'never', '--network', 'none']

// A named mount can create a missing volume. Inspect all three before using any of them.
function inspectVolumes(docker, project, volumes, names = volumeNames) {
  const format = '{{.CreatedAt}} {{.Name}} {{json (index .Labels "com.docker.compose.project")}} '
    + '{{json (index .Labels "com.docker.compose.volume")}}'
  const lines = docker(['volume', 'inspect', '--format', format, ...volumes]).split('\n')
  if (lines.length !== volumes.length) throw new Error('Missing ledger volumes.')
  return lines.map((line, i) => {
    const [created] = line.split(' ')
    const time = Date.parse(created)
    if (!Number.isFinite(time) || line !== `${created} ${volumes[i]} "${project}" "${names[i]}"`) {
      throw new Error('Unexpected ledger volume.')
    }
    return time
  })
}

// The ordered file label includes this runner's private overlay. Pin full
// IDs so a later project member can never become a removal target.
function projectContainers(docker, project, files) {
  const orderedFiles = files.join(',')
  const format = '{{.ID}} {{.Label "com.docker.compose.project.config_files"}}'
  const listing = docker(['ps', '--all', '--no-trunc', '--filter', 'label=com.docker.compose.project=' + project,
    '--format', format])
  if (!listing) return []
  return listing.split('\n').map(line => {
    const id = line.split(' ')[0]
    if (!/^[0-9a-f]{64}$/u.test(id) || line !== id + ' ' + orderedFiles) throw new Error('Unexpected ledger container.')
    return id
  }).sort()
}

// The runner starts with null before backup. Clear the private snapshot
// while checking ownership or recreating so an interruption blocks EXIT
// teardown. Only the original stopped generation has a fixed set of IDs.
function pinTeardown(config, created, containers) {
  fs.writeFileSync(join(dirname(config), 'ledger-ownership'), created ? JSON.stringify({ created, containers }) : '')
}

function teardownPins(scratch) {
  return JSON.parse(fs.readFileSync(join(scratch, 'ledger-ownership'), 'utf8'))
}

function verifyTeardown(docker, project, files, pins) {
  const containers = projectContainers(docker, project, files)
  if (pins?.containers && !isDeepStrictEqual(containers, pins.containers)) throw new Error('Unexpected ledger containers.')

  // Startup can fail before creating all three volumes. List by name so a
  // foreign volume with a matching name cannot hide behind its project label.
  const listed = docker(['volume', 'ls', '-q', '--filter', 'name=' + project + '_']).split('\n').filter(Boolean)
  const names = volumeNames.filter(name => listed.includes(project + '_' + name))
  if (names.length !== listed.length) throw new Error('Unexpected ledger volumes.')
  const volumes = names.map(name => project + '_' + name)
  const created = volumes.length ? inspectVolumes(docker, project, volumes, names) : []
  if (pins !== null && !isDeepStrictEqual(created, pins.created)) throw new Error('Changed ledger volumes.')
  return containers
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    verifyTeardown(ledgerDocker(new Set()), process.argv[3], process.argv.slice(4), teardownPins(process.argv[2]))
  } catch {
    process.exitCode = 1
  }
}

function ledgerArchive(passwords) {
  return (command, ...args) => {
    const result = childProcess.spawnSync(command, args, { encoding: 'utf8', timeout: commandMilliseconds, maxBuffer: 16 << 20 })
    checkLedgerOutput(passwords, result)
    return result.stdout
  }
}

function journalMount(config, project) {
  return { target: join(config, 'session/audit'), source: project, fstype: 'tmpfs' }
}

function verifyFixtureMounts(archiveCommand, scratch, expected) {
  const { filesystems } = JSON.parse(archiveCommand('findmnt', '--list', '--json', '--output', 'TARGET,SOURCE,FSTYPE'))
  const mounts = filesystems.filter(({ target }) => target.startsWith(scratch + '/'))
  if (!isDeepStrictEqual(mounts, expected)) throw new Error('Unexpected fixture mount.')
}

function privateArchive(file) {
  const info = fs.lstatSync(file)
  if (!info.isFile() || info.uid !== 0 || (info.mode & 0o777) !== 0o600) throw new Error('Expected a private ledger archive.')
}

// Two volume archives can have identical listings but different contents.
function archiveDigests(archiveCommand, files) {
  const output = archiveCommand('sudo', '-n', 'sha256sum', ...files)
  const lines = output.trimEnd().split('\n')
  if (lines.length !== files.length || lines.some((line, i) => !/^[a-f0-9]{64}  /u.test(line) || line.slice(66) !== files[i])) {
    throw new Error('Missing ledger archive digests.')
  }
  return output
}

function verifyArchive(archiveCommand, file, required = []) {
  privateArchive(file)
  const listing = archiveCommand('sudo', '-n', 'tar', '-tzf', file).split('\n').slice(0, -1)
  const members = new Set(listing)
  if (members.size < 2 || required.some(path => !members.has(path))) throw new Error('Missing ledger archive contents.')
  return listing
}

function ledgerInputs(archiveCommand, config, candidate) {
  const scratch = dirname(config)
  const outside = ['rollout-bundle', 'artifacts', 'reference.env']
  if (candidate) outside.push('host')
  const inputs = outside.map(name => join(scratch, name))
  const owner = fs.lstatSync(scratch)
  if (scratch === '/' || fs.realpathSync(scratch) !== scratch || owner.uid !== process.getuid()
    || (owner.mode & 0o777) !== 0o700) throw new Error('Expected private runner scratch.')
  const roots = [config, ...inputs]
  for (const root of roots) {
    const info = fs.lstatSync(root)
    const env = root === join(scratch, 'reference.env')
    if (info.uid !== owner.uid || !(env ? info.isFile() && (info.mode & 0o777) === 0o600 : info.isDirectory())) {
      throw new Error('Missing private ledger input.')
    }
  }
  // The staged host can contain npm links. Never dereference one into the
  // caller's stage, the build tree or another part of the runner's scratch.
  const links = archiveCommand('sudo', '-n', 'find', ...roots, '-type', 'l', '-print0')
  for (const link of links.split('\0').filter(Boolean)) {
    const root = roots.find(path => link.startsWith(path + '/'))
    if (!root || !fs.realpathSync(link).startsWith(root + '/')) throw new Error('Unexpected ledger input link.')
  }
  return outside
}

function archiveLedger(archiveCommand, config, volumes, candidate) {
  const scratch = dirname(config)
  const backup = join(scratch, 'backup')
  const inputs = ledgerInputs(archiveCommand, config, candidate).map(name => join(scratch, name))
  fs.mkdirSync(backup, { mode: 0o700 })
  const files = archiveNames.map(name => join(backup, name))
  const volumeFiles = files.slice(0, volumeNames.length)
  const [configFile, outsideFile] = files.slice(volumeNames.length)
  for (const [i, volume] of volumes.entries()) {
    archiveCommand('docker', ...archiveRun,
      '--volume', volume + ':/from:ro', '--volume', backup + ':/to', archiveImage,
      'tar', '-C', '/from', '--numeric-owner', '-cpzf', '/to/' + volumeNames[i] + '.tgz', '.')
  }
  // Cross the Session audit mount and keep the socket directories themselves.
  archiveCommand('sudo', '-n', 'tar', '-C', config, '--exclude', './relay/*', '--exclude', './products-relay/*',
    '--exclude', './functions/*', '--exclude', './doors/*/*', '--dereference', '--numeric-owner', '-cpzf', configFile, '.')
  archiveCommand('sudo', '-n', 'tar', '-C', '/', '--dereference', '--numeric-owner', '-cpzf', outsideFile,
    ...inputs.map(path => path.slice(1)))
  if (fs.readdirSync(backup).length !== files.length || files.some(file => !fs.lstatSync(file).isFile())) {
    throw new Error('Incomplete ledger backup.')
  }
  archiveCommand('sudo', '-n', 'chmod', '0600', ...files)
  for (const file of volumeFiles) verifyArchive(archiveCommand, file)
  const digests = archiveDigests(archiveCommand, files)
  verifyArchive(archiveCommand, configFile, [
    './session/audit/audit.jsonl', './breg/audit/audit.jsonl', ...connectionInputs.map(path => './' + path),
    './relay/', './products-relay/', './functions/', './doors/functions/',
  ])
  const required = ['rollout-bundle/manifest.json', 'artifacts/bregctl', 'artifacts/registry-session', 'reference.env',
    candidate ? 'host/host.mjs' : 'artifacts/breg']
  verifyArchive(archiveCommand, outsideFile, required.map(path => join(scratch, path).slice(1)))
  return digests
}

// GNU tar compares file bytes but misses extra files and directory owners.
function outsideInventory(root, names, stat) {
  const entries = new Map()
  function visit(path) {
    const file = join(root, path)
    const info = stat(file)
    if (!info.isFile() && !info.isDirectory()) throw new Error('Unexpected ledger input.')
    entries.set(info.isDirectory() ? path + '/' : path, [info.mode, info.uid, info.gid])
    if (info.isDirectory()) {
      for (const name of fs.readdirSync(file)) visit(join(path, name))
    }
  }
  for (const name of names) visit(name)
  return entries
}

function privateBackup(scratch) {
  const backup = join(scratch, 'backup')
  const info = fs.lstatSync(backup)
  if (!info.isDirectory() || info.uid !== process.getuid() || (info.mode & 0o777) !== 0o700) {
    throw new Error('Expected the private ledger backup.')
  }
  return backup
}

function restoreOutside(archiveCommand, config, candidate, stopped) {
  const scratch = dirname(config)
  const names = ledgerInputs(archiveCommand, config, candidate)
  const backup = privateBackup(scratch)
  // Match every member against the stopped copies, including dereferenced npm links.
  const archive = join(backup, 'outside-inputs.tgz')
  const original = outsideInventory(scratch, names, fs.statSync)
  const expected = [...original.keys()].map(path => scratch.slice(1) + '/' + path)
  if (!isDeepStrictEqual(verifyArchive(archiveCommand, archive).sort(), expected.sort())) throw new Error('Unexpected archive contents.')

  // Strip the saved absolute prefix into an empty private directory. Compare
  // bytes, modes and numeric owners on both sides before moving any original.
  const strip = '--strip-components=' + scratch.slice(1).split('/').length
  const restored = fs.mkdtempSync(join(scratch, 'restore-'))
  archiveCommand('sudo', '-n', 'tar', '-C', scratch, strip, '--numeric-owner', '--dereference', '-dzf', archive)
  archiveCommand('sudo', '-n', 'tar', '-C', restored, strip, '--numeric-owner', '-xpzf', archive)
  const recovered = outsideInventory(restored, fs.readdirSync(restored), fs.lstatSync)
  if (!isDeepStrictEqual(recovered, original)) throw new Error('Unexpected restored ledger inputs.')
  archiveCommand('sudo', '-n', 'tar', '-C', restored, strip, '--numeric-owner', '-dzf', archive)
  for (const name of names) {
    fs.renameSync(join(scratch, name), join(stopped, name))
    fs.renameSync(join(restored, name), join(scratch, name))
  }
}

export function proveProvidedLedger({ composeArgs, applicationContainer, bundle, manifest, recordId, passwords }) {
  const docker = ledgerDocker(passwords)
  const archiveCommand = ledgerArchive(passwords)
  const { database, role } = ledgerNames(manifest.serviceId)
  const blocks = provisionedDatabases(manifest)
  const projectAndFiles = composeArgs.slice(3)
  const composeFiles = projectAndFiles.filter((_, i) => projectAndFiles[i - 1] === '--file')
  const candidate = projectAndFiles.some(path => path.endsWith('/candidate-host.compose.yaml'))
  let rotatedApplication
  let firstFinish
  try {
    firstFinish = verifyProvision(docker, composeArgs, applicationContainer, blocks)
  } catch {
    throw new Error('Could not verify creation of the provided ledger.')
  }
  const rowFailure = 'Could not verify the registration and migration in the provided ledger.'
  let migrations
  try {
    const { files } = parseManifestConnections(manifest.connections).migrations.get('ledger')
    if (files.length !== 1) throw new Error('Expected one ledger migration.')
    const { version, name, path } = files[0]
    const digest = sha256(fs.readFileSync(join(bundle, path)))
    migrations = [{ version, name, sha256: digest }]
  } catch {
    throw new Error(rowFailure)
  }

  function verifyRows(container, id = recordId) {
    try {
      const actual = readLedger(docker, container, database, role, id)
      const markers = [{ record_id: id, database, role }]
      if (!isDeepStrictEqual(actual, { markers, migrations })) throw new Error('Unexpected ledger rows.')
    } catch {
      throw new Error(rowFailure)
    }
  }
  verifyRows(applicationContainer)
  function verifyRepeat(since, previousApplication) {
    let container
    try {
      container = docker([...composeArgs, 'ps', '--quiet', 'application'])
      verifyProvision(docker, composeArgs, container, blocks, Math.max(since, firstFinish + 1), previousApplication)
    } catch {
      throw new Error('Could not verify reuse of the provided ledger.')
    }
    verifyRows(container)
    return container
  }

  async function rotate({ config, compose, scanLogs, register }) {
    scanLogs()
    try {
      const previous = rotateCredential(config, composeArgs, bundle, role, passwords)
      const up = ['up', '-d', '--no-build', '--pull', 'never']
      const since = Date.now()
      compose(...up)
      const before = docker([...composeArgs, 'ps', '--quiet', 'application'])
      verifyProvision(docker, composeArgs, before, blocks, since)
      scanLogs()
      compose(...up, '--force-recreate', 'application')
      const after = docker([...composeArgs, 'ps', '--quiet', 'application'])
      if (!/^[0-9a-f]{12,64}$/u.test(after) || after === before) throw new Error('Expected a replacement application.')
      const freshId = await register()
      if (!/^[0-9a-f-]{36}$/iu.test(freshId) || freshId === recordId) throw new Error('Expected another registration.')
      verifyRows(after)
      verifyRows(after, freshId)
      verifyOldPasswordRefused(docker, after, database, role, previous)
      rotatedApplication = after
      return after
    } catch {
      throw new Error('Could not verify rotation of the provided ledger credential.')
    }
  }

  function verifyRetention(config, container) {
    try {
      const project = fixtureProject(config, composeArgs, bundle)
      const postgres = docker([...composeArgs, 'ps', '--quiet', 'postgres'])
      const host = docker(['inspect', '--format', `{{(index .NetworkSettings.Networks "${project}_database").IPAddress}}`, postgres])
      // Render against the existing sibling without replacing the provided inputs or deploying the overlay.
      const mapping = join(dirname(config), 'mapped-ledger.json')
      const ledger = { host, port: 5432, database: sibling.database, credentialRef: 'secret:file/' + siblingCredential }
      // The other provided connections stay provided. Only the ledger moves.
      const kept = blocks.filter(({ connection }) => connection !== 'ledger')
      const provided = kept.filter(({ connection }) => connection !== '_store')
        .map(({ connection }) => [connection, { provided: true }])
      fs.writeFileSync(mapping, JSON.stringify({
        apiVersion: 'id.registrystack.org/formats/platform/connections/v1alpha1',
        kind: 'PlatformConnectionsConfig', connections: { ledger, ...Object.fromEntries(provided) },
      }), { mode: 0o600, flag: 'wx' })
      const render = renderLedger(config, bundle, mapping)
      checkLedgerOutput(passwords, render)
      const warning = 'render-connections: warning: connection ledger is no longer provided. '
        + `Its database ${database} and role ${role} are kept in PostgreSQL. Nothing was dropped. `
        + 'Back up or drop the database yourself, then delete connection-ledger from the credential directory to stop this warning.\n'
      if (render.stderr !== warning) throw new Error('Expected the retention warning.')
      const { services, configs } = JSON.parse(render.stdout)
      // Compose mounts the mapping from this file into the read-only application.
      const mapped = JSON.parse(fs.readFileSync(configs['connection-ledger'].file.replaceAll('$$', '$'), 'utf8'))
      const provision = services['connections-provision']
      if (Boolean(provision) !== (kept.length > 0) || mapped.database !== sibling.database
        || provision?.command.some((value, index) => value === 'ledger' && provision.command[index - 1] === '--provided')) {
        throw new Error('Expected a mapped ledger.')
      }
    } catch {
      throw new Error('Could not verify retention of the provided ledger.')
    }
    verifyRows(container)
  }

  function activeProject(config) {
    const project = fixtureProject(config, composeArgs, bundle)
    const active = ['compose', '--env-file', join(dirname(config), 'reference.env'), ...projectAndFiles]
    if (!isDeepStrictEqual(composeArgs, active) || active.at(-1) !== join(config, 'connections.compose.json')) {
      throw new Error('Expected the original project and overlays.')
    }
    return project
  }

  let volumeBackup
  function inspectBackup(config) {
    try {
      const project = activeProject(config)
      pinTeardown(config)
      const scratch = dirname(config)
      const application = docker([...composeArgs, 'ps', '--quiet', 'application'])
      if (!rotatedApplication || !/^[0-9a-f]{64}$/u.test(application)
        || application === rotatedApplication || application === applicationContainer) throw new Error('Expected the rolled host.')
      // Tie the running service to this runner's private export as well as its random project.
      const hostFormat = '{{.Id}} {{.State.Running}} {{index .Config.Labels "com.docker.compose.project"}} '
        + '{{index .Config.Labels "com.docker.compose.service"}} {{range .Mounts}}{{if eq .Destination "/run/bundle"}}{{json .Source}}{{end}}{{end}}'
      const host = docker(['inspect', '--format', hostFormat, application])
      if (host !== `${application} true ${project} application ${JSON.stringify(join(scratch, 'rollout-bundle'))}`) {
        throw new Error('Unexpected ledger host.')
      }
      const volumes = volumeNames.map(name => project + '_' + name)
      volumeBackup = { created: inspectVolumes(docker, project, volumes) }
      return { application, volumes }
    } catch {
      throw new Error('Could not verify the ledger backup resources.')
    }
  }

  function requireStopped(project) {
    const running = docker(['ps', '--quiet', '--filter', 'label=com.docker.compose.project=' + project])
    if (running) throw new Error(`${running.split('\n').length} still running`)
  }

  // Even a partial stop or startup can emit logs. Preserve the first failure.
  function withLogScan(scanLogs, action) {
    let result
    let failure
    try {
      result = action()
    } catch (error) {
      failure = error
    }
    try {
      scanLogs()
    } catch (error) {
      failure ??= error
    }
    if (failure) throw failure
    return result
  }

  function stopProject(compose) {
    try {
      compose('stop')
    } catch {
      throw new Error('Could not stop the ledger fixture.')
    }
  }

  function stopForBackup({ config, compose, scanLogs }) {
    const resources = inspectBackup(config)
    const project = activeProject(config)
    try {
      volumeBackup.containers = projectContainers(docker, project, composeFiles)
      if (!volumeBackup.containers.includes(resources.application)) throw new Error('Missing ledger application.')
      pinTeardown(config, volumeBackup.created, volumeBackup.containers)
    } catch {
      throw new Error('Could not verify the ledger backup resources.')
    }
    withLogScan(() => scanLogs(volumeBackup.containers), () => stopProject(compose))
    try {
      requireStopped(project)
    } catch {
      throw new Error('Could not stop the ledger fixture.')
    }
    // Both the privileged link scan and the archives can cross mount points.
    try {
      verifyFixtureMounts(archiveCommand, dirname(config), [journalMount(config, project)])
    } catch {
      throw new Error('Could not restore the stopped ledger configuration.')
    }
    try {
      volumeBackup.digests = archiveLedger(archiveCommand, config, resources.volumes, candidate)
    } catch {
      throw new Error('Could not archive the stopped ledger fixture.')
    }
    return resources
  }

  function restoreConfig(inputs) {
    const matchesRollout = stagedRollouts.get(composeArgs)
    try {
      if (!matchesRollout?.()) throw new Error('Unexpected rollout inputs.')
    } catch {
      throw new Error('Could not restore the stopped ledger configuration.')
    }
    const resources = stopForBackup(inputs)
    const { config } = inputs
    const scratch = dirname(config)
    const archive = join(scratch, 'backup/reference-config.tgz')
    const stopped = join(scratch, 'stopped')
    try {
      const project = fixtureProject(config, composeArgs, bundle)
      const mount = journalMount(config, project)
      const journal = mount.target
      // Check the bytes and numeric owners before releasing the volatile copy.
      verifyFixtureMounts(archiveCommand, scratch, [mount])
      archiveCommand('sudo', '-n', 'tar', '-C', config, '--numeric-owner', '-dzf', archive, './session/audit')
      fs.mkdirSync(stopped, { mode: 0o700 })
      restoreOutside(archiveCommand, config, candidate, stopped)
      archiveCommand('sudo', '-n', 'umount', journal)
      verifyFixtureMounts(archiveCommand, scratch, [])
      fs.renameSync(config, join(stopped, 'input'))

      // Keep every mount at the path supervised by the parent EXIT trap.
      fs.mkdirSync(config, { mode: 0o700 })
      fs.mkdirSync(journal, { recursive: true, mode: 0o700 })
      const options = `size=512k,mode=0700,uid=${process.getuid()},gid=${process.getgid()},nosuid,nodev,noexec`
      archiveCommand('sudo', '-n', 'mount', '-t', 'tmpfs', '-o', options, project, journal)
      verifyFixtureMounts(archiveCommand, scratch, [mount])
      if (fs.readdirSync(journal).length) throw new Error('Expected an empty journal.')
      archiveCommand('sudo', '-n', 'tar', '-C', config, '--numeric-owner', '-xpzf', archive)
      archiveCommand('sudo', '-n', 'tar', '-C', config, '--numeric-owner', '-dzf', archive)
      if (!matchesRollout()) throw new Error('Unexpected rollout inputs.')
      volumeBackup.config = config
    } catch {
      throw new Error('Could not restore the stopped ledger configuration.')
    }
    return resources
  }

  function verifiedBackup(config) {
    const backup = privateBackup(dirname(config))
    const files = archiveNames.map(name => join(backup, name))
    for (const file of files) privateArchive(file)
    if (archiveDigests(archiveCommand, files) !== volumeBackup.digests) throw new Error('Unexpected ledger archive.')
    return backup
  }

  function recreate() {
    try {
      if (!volumeBackup?.config || !stagedRollouts.get(composeArgs)?.()) throw new Error('Missing restored configuration.')
      const { config, containers, created } = volumeBackup
      const project = activeProject(config)
      ledgerInputs(archiveCommand, config, candidate)
      const backup = verifiedBackup(config)
      archiveCommand('sudo', '-n', 'tar', '-C', config, '--numeric-owner', '-dzf', join(backup, 'reference-config.tgz'))
      archiveCommand('sudo', '-n', 'tar', '-C', '/', '--numeric-owner', '-dzf', join(backup, 'outside-inputs.tgz'))
      const volumes = volumeNames.map(name => project + '_' + name)
      requireStopped(project)
      pinTeardown(config)
      if (!isDeepStrictEqual(projectContainers(docker, project, composeFiles), containers)
        || !isDeepStrictEqual(inspectVolumes(docker, project, volumes), created)) {
        throw new Error('Unexpected stopped ledger resources.')
      }
      // Remove only the stopped IDs and the three verified names, without force.
      pinTeardown(config, created, containers)
      docker(['rm', ...containers])
      docker(['volume', 'rm', ...volumes])
      pinTeardown(config)
      archiveCommand('docker', ...composeArgs, 'create', ...candidate ? ['--no-build', '--pull', 'never'] : ['--build'])
      const fresh = inspectVolumes(docker, project, volumes)
      if (fresh.some((time, i) => time <= created[i])) throw new Error('Expected fresh ledger volumes.')
      pinTeardown(config, fresh)
      volumeBackup.recreated = fresh
    } catch {
      throw new Error('Could not recreate the stopped ledger fixture.')
    }
  }

  function restoreVolumes() {
    try {
      if (!volumeBackup?.recreated) throw new Error('Missing recreated project.')
      const project = activeProject(volumeBackup.config)
      const volumes = volumeNames.map(name => project + '_' + name)
      pinTeardown(volumeBackup.config)
      if (!isDeepStrictEqual(inspectVolumes(docker, project, volumes), volumeBackup.recreated)) throw new Error('Unexpected ledger volumes.')
      pinTeardown(volumeBackup.config, volumeBackup.recreated)
      const backup = verifiedBackup(volumeBackup.config)
      requireStopped(project)
      for (const volume of volumes) {
        if (archiveCommand('docker', ...archiveRun, '--volume', volume + ':/to:ro', archiveImage,
          'find', '/to', '-mindepth', '1', '-printf', 'x', '-quit')) throw new Error('Expected an empty ledger volume.')
      }
      for (const [i, volume] of volumes.entries()) {
        const tar = ['--volume', backup + ':/from:ro', archiveImage, 'tar', '-C', '/to', '--numeric-owner']
        const file = '/from/' + volumeNames[i] + '.tgz'
        archiveCommand('docker', ...archiveRun, '--volume', volume + ':/to', ...tar, '-xpzf', file)
        archiveCommand('docker', ...archiveRun, '--volume', volume + ':/to:ro', ...tar, '-dzf', file)
      }
    } catch {
      throw new Error('Could not restore the stopped ledger volumes.')
    }
  }

  // Provisioning can repair a missing database mark. Read the stopped backup's
  // catalog as the ledger role before any provisioner or migration can run.
  function verifyRestoredCatalog(config) {
    const project = activeProject(config)
    const postgres = docker([...composeArgs, 'ps', '--quiet', 'postgres'])
    if (!/^[0-9a-f]{64}$/u.test(postgres)) throw new Error('Missing restored PostgreSQL container.')
    const image = docker(['inspect', '--format', '{{.Image}}', postgres])
    if (!/^sha256:[0-9a-f]{64}$/u.test(image)) throw new Error('Missing restored PostgreSQL image.')
    const password = ledgerPassword(join(config, 'connection-credentials/connection-ledger'), role)
    const ca = '/run/postgres-ca.pem'
    const connection = `host=postgres dbname=${database} user=${role} sslmode=verify-full sslrootcert=${ca}`
      + ' options=-cdefault_transaction_read_only=on'
    const mark = 'registry-functions:register-business/ledger'
    const sql = `SELECT d.datdba = 'postgres'::regrole,
        registration.relowner = r.oid, migration.relowner = r.oid,
        pg_catalog.shobj_description(r.oid, 'pg_authid') IS NOT DISTINCT FROM '${mark}',
        pg_catalog.shobj_description(d.oid, 'pg_database') IS NOT DISTINCT FROM '${mark}'
      FROM pg_catalog.pg_database d
      JOIN pg_catalog.pg_roles r ON r.rolname = current_user
      JOIN pg_catalog.pg_class registration ON registration.oid = 'public.registration_markers'::regclass
      JOIN pg_catalog.pg_class migration ON migration.oid = 'public.registry_migrations'::regclass
      WHERE d.datname = current_database()`
    // Without a TTY, psql -W reads the password from stdin.
    const result = docker(['run', '--rm', '-i', '--pull', 'never', '--network', project + '_database',
      '--user', 'nobody', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
      '--volume', join(config, 'trust/postgres-ca.pem') + ':' + ca + ':ro',
      image, 'psql', '-XAtW', '-d', connection, '-c', sql], password + '\n')
    if (result !== 't|t|t|t|t') throw new Error('Unexpected restored ledger catalog.')
  }

  let restoredConfig
  function restore(inputs) {
    const { application } = restoreConfig(inputs)
    recreate()
    restoreVolumes()
    return withLogScan(inputs.scanLogs, () => {
      const since = Date.now()
      // Even a failed up can leave part of the restored project running.
      restoredConfig = inputs.config
      const up = ['up', '--wait', '--wait-timeout', '60', '--no-build', '--pull', 'never']
      try {
        inputs.compose(...up, 'postgres')
        verifyRestoredCatalog(inputs.config)
      } catch {
        throw new Error('Could not verify the restored ledger catalog.')
      }
      try {
        inputs.compose(...up)
      } catch {
        throw new Error('Could not deploy the restored ledger fixture.')
      }
      return verifyRepeat(since, application)
    })
  }

  // The refusal names the step that failed and never an error's text: a parser, a file
  // access or Docker can repeat an input. The two details it adds are shapes made here.
  function stopRestored(compose) {
    if (!restoredConfig) return
    let step
    try {
      step = 'read the ownership snapshot'
      const pins = teardownPins(dirname(restoredConfig))
      step = 'clear the ownership snapshot'
      pinTeardown(restoredConfig)
      step = 'name the project'
      const project = activeProject(restoredConfig)
      step = 'match the restored volumes'
      if (!isDeepStrictEqual(pins?.created, volumeBackup.recreated)) throw new Error('Changed ledger volumes.')
      step = 'verify the containers and volumes'
      const containers = verifyTeardown(docker, project, composeFiles, pins)
      // EXIT may retry ordinary cleanup only after ownership is established.
      step = 'write the ownership snapshot'
      pinTeardown(restoredConfig, volumeBackup.recreated)
      step = 'run Compose stop'
      compose('stop')
      step = 'confirm that no container runs'
      requireStopped(project)
      return containers
    } catch (error) {
      const detail = /^\d+ still running$/u.exec(error?.message)?.[0]
        ?? /^Ledger probe command failed: (exit \d+|[A-Z0-9]+)\.$/u.exec(error?.message)?.[1]
      throw new Error(`Could not stop the ledger fixture. Failed to ${step}${detail ? ` (${detail})` : ''}.`)
    }
  }

  return { verifyRepeat, rotate, verifyRetention, inspectBackup, stopForBackup, restoreConfig, recreate, restoreVolumes,
    restore, stopRestored }
}

export function proveLedgerIsolation({ config, composeArgs, applicationContainer, manifest, passwords }) {
  const docker = ledgerDocker(passwords)
  try {
    // Override only this one-shot's inputs. The application's sole mapping stays ledger.
    // The log scanner includes connection-*.json, which cannot name a provided mapping.
    const path = join(config, 'sibling.json')
    const credential = join(config, 'connection-credentials', siblingCredential)
    const options = { mode: 0o600, flag: 'wx' }
    fs.writeFileSync(path, JSON.stringify({ ...manifest, serviceId: 'sibling' }), options)
    const password = randomBytes(32).toString('base64url')
    passwords.add(password)
    appendLedgerPassword(config, password)
    fs.writeFileSync(credential, JSON.stringify({ user: sibling.role, password }), options)
    // Provision only the sibling's ledger, so the deployment's store and other
    // provided connections keep their own credentials and databases.
    const report = docker([...composeArgs, 'run', '-T', '--no-deps', '--pull', 'never',
      '--volume', path + ':/run/provision/manifest.json:ro',
      '--volume', credential + ':/run/provision/credentials/connection-ledger:ro', 'connections-provision',
      ...siblingProvision])
    verifyReport(report, [{ connection: 'ledger', ...sibling }], true)
  } catch {
    throw new Error('Could not provision the sibling function database.')
  }

  const { database, role } = ledgerNames(manifest.serviceId)
  try {
    const result = probeLedger(docker, applicationContainer, database, role, `
      // HBA can refuse even a nonexistent database before PostgreSQL looks it up.
      const sibling = ${JSON.stringify(sibling.database)}
      const targets = ['business', 'postgres', sibling]
      const { rows } = await client.query(
        'SELECT datname FROM pg_database WHERE datallowconn AND datname = ANY($1)', [targets])
      if (rows.length !== targets.length) throw new Error('Missing database.')
      for (const target of targets) {
        const other = connectTo(target)
        try {
          await other.connect()
          throw new Error('Unexpected database access.')
        } catch (error) {
          const refused = target === sibling
            ? error.code === '42501' && error.message.startsWith('permission denied for database')
            : error.code === '28000' && error.message.startsWith('pg_hba.conf rejects connection')
          if (!refused) throw error
        } finally {
          await other.end()
        }
      }
      process.stdout.write('ok')
    `)
    if (result !== 'ok') throw new Error('Missing isolation result.')
  } catch {
    throw new Error('Could not verify ledger database isolation.')
  }
}
