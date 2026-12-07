// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { connect } from 'node:net'
import { mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises'
import { delimiter, dirname, join } from 'node:path'
import { promisify } from 'node:util'

const execute = promisify(execFile)
const functionDirectory = ['functions', 'register-business']

export async function editAfterBuild(project) {
  const authorFile = join(project, 'project', 'registry.yaml')
  const original = await readFile(authorFile, 'utf8')
  const invalidYaml = '\npreview edit: [\n'
  const helper = join(project, 'node_modules', '@registrystack', 'client', 'preview', 'cli.mjs')
  const source = await readFile(helper, 'utf8')
  const buildLine = /^    await buildPreview\([^\n]+\)$/mu
  assert.ok(buildLine.test(source), 'The installed preview CLI has no build call for the native source probe.')
  const edited = source.replace(buildLine, line =>
    line + '\n    await (await import("node:fs/promises")).appendFile('
    + JSON.stringify(authorFile) + ', ' + JSON.stringify(invalidYaml) + ')')
  await writeFile(helper, edited)
  return async () => {
    assert.equal(await readFile(authorFile, 'utf8'), original + invalidYaml)
    await writeFile(authorFile, original)
  }
}

async function assertClosed(origin) {
  const { hostname, port, protocol } = new URL(origin)
  assert.equal(hostname, '127.0.0.1')
  assert.equal(protocol, 'http:')
  assert.ok(port)
  await assert.rejects(new Promise((resolve, reject) => {
    const socket = connect({ host: hostname, port: Number(port) })
    socket.once('connect', () => { socket.destroy(); resolve() })
    socket.once('error', reject)
    socket.setTimeout(2_000, () => { socket.destroy(); reject(new Error('Listener close check timed out.')) })
  }), { code: 'ECONNREFUSED' })
}

async function refusedStart(start, stop, env, expected) {
  let stdout
  try {
    ({ stdout } = await execute(start[0], start.slice(1), { env, timeout: 240_000 }))
  } catch (error) {
    assert.equal(typeof error.code, 'number', 'Preview start did not exit with a refusal.')
    stdout = error.stdout
  }
  const report = JSON.parse(stdout)
  if (report.status === 'ready') await stop(report.run_id)
  assert.equal(report.status, 'refused')
  assert.equal(report.run_id, undefined, 'Startup returned a run that still needs recovery.')
  for (const key of ['application', 'preview', 'products', 'database']) assert.equal(report[key], undefined)
  assert.ok(!JSON.stringify(report).includes('http://127.0.0.1:'), 'Refusal disclosed a loopback URL.')
  assert.match(report.error.message, expected)
  return report.error.message
}

export async function editBeforeCapture({ project, state, env, start, stop, docker }) {
  // The launcher checks the Docker image after inspecting native authority.
  // Change the authored input here, before the real worker copies it.
  const path = join(project, 'project', 'registry.yaml')
  const original = await readFile(path, 'utf8')
  const edited = original + '\n# Edit after authority preflight.\n'
  const bin = join(state, 'test-bin')
  const trace = join(state, 'docker-commands')
  await mkdir(bin)
  await writeFile(join(bin, 'docker'), `#!${process.execPath}
const { appendFileSync, writeFileSync } = require('node:fs')
const { spawnSync } = require('node:child_process')
const args = process.argv.slice(2)
appendFileSync(${JSON.stringify(trace)}, args.slice(0, 2).join(' ') + '\\n')
if (args[0] === 'image' && args[1] === 'inspect') {
  writeFileSync(${JSON.stringify(path)}, ${JSON.stringify(edited)})
}
const result = spawnSync('docker', args, {
  env: { ...process.env, PATH: ${JSON.stringify(env.PATH)} }, stdio: 'inherit',
})
if (result.error) throw result.error
process.exitCode = result.status ?? 1
`, { mode: 0o700 })
  await refusedStart(start, stop, { ...env, PATH: bin + delimiter + env.PATH },
    /BReg source changed after preview authority was checked/i)
  assert.equal(await readFile(path, 'utf8'), edited)
  const commands = (await readFile(trace, 'utf8')).trim().split('\n')
  assert.ok(commands.includes('image inspect'), 'The launcher edit did not run.')
  assert.ok(commands.every(name => name === 'version --format' || name === 'image inspect'),
    'Startup attempted Docker provisioning after a native source edit.')
  assert.ok(!(await readdir(state)).some(name => /^[a-f0-9]{32}$/u.test(name)),
    'The refused startup retained its run directory.')
  assert.equal((await docker('volume', 'ls', '-q', '--filter',
    'label=org.registrystack.rstack.state-root=' + state)).trim(), '')
  return { name: 'changed-native-source-refusal', readyUrl: false, newDatabaseState: false }
}

export async function failedStart({
  project, state, env, start, stop, docker, afterBreg, buildFailure,
}) {
  const entry = join(project, ...functionDirectory, 'index.ts')
  const marker = join(project, 'observed-startup.json')
  if (afterBreg) {
    // The launcher starts the installed preview runtime after BReg is ready.
    // Replace the runtime in this fixture to exercise cleanup of the reserved
    // application listener as well as BReg's listener.
    const runtime = join(project, 'node_modules', '@registrystack', 'client', 'preview', 'run.mjs')
    assert.ok((await stat(runtime)).isFile(), 'The installed preview runtime is missing.')
    await writeFile(runtime, `
import { createServer } from 'node:http'
import { readdir, readFile, stat, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
const config = JSON.parse(await readFile(process.env.RSTACK_PREVIEW_CONFIG, 'utf8'))
const { origin, port, runId, breg, preview } = config
const ready = await fetch(new URL('/ready', breg.baseUrl), { signal: AbortSignal.timeout(2_000) })
if (!ready.ok) throw new Error('BReg was not ready.')
await ready.body?.cancel()
const session = preview.session
if (!session || preview.authorizationFile) throw new Error('Expected a Session-backed preview.')
const sessionReady = await fetch(new URL('/healthz', session.checkOrigin), { signal: AbortSignal.timeout(2_000) })
if (!sessionReady.ok) throw new Error('Session was not ready.')
await sessionReady.body?.cancel()
const run = dirname(process.env.RSTACK_PREVIEW_CONFIG)
const authorizationFiles = (await readdir(run))
  .filter(name => name.startsWith('application-preview-actor-authorization-')
    || name.startsWith('application-preview-authorization-service-')
    || name.startsWith('session-function-key-'))
const credentialFiles = ['session-client-secret', ...authorizationFiles].map(name => join(run, name))
for (const file of credentialFiles) {
  const credential = await stat(file)
  if (!credential.isFile() || (credential.mode & 0o077) !== 0) throw new Error('Expected a private preview credential.')
}
// The supervisor must observe a failed poll, and its pooled connection must
// close so Node can exit with the listener still open and unreferenced.
const server = createServer((_request, response) => response.writeHead(503, { connection: 'close' }).end())
const firstProbe = new Promise(resolve => server.once('request', resolve))
await new Promise((resolve, reject) => {
  server.once('error', reject)
  server.listen(port, '127.0.0.1', resolve)
})
await writeFile(${JSON.stringify(marker)}, JSON.stringify({
  runId, credentialFiles, listeners: [origin, breg.baseUrl, session.publicOrigin, session.checkOrigin, session.passCheckOrigin],
}), { flag: 'wx', mode: 0o600 })
await firstProbe
server.unref()
throw new Error('Synthetic preview initialization refusal.')
`)
  } else {
    await buildFailure.edit(entry, await readFile(entry, 'utf8'))
  }

  const message = await refusedStart(start, stop, env, afterBreg
    ? /application exited before readiness/
    : /application-preview-build refused/)
  assert.match(message, /owner-only run log|logs were kept|logs kept/i)

  const [runId, ...otherFailures] = await readdir(join(state, 'failed'))
  assert.match(runId, /^[A-Za-z0-9-]+$/u)
  assert.deepEqual(otherFailures, [])
  const logs = join(state, 'failed', runId, 'logs')
  const stage = afterBreg ? 'application-runtime' : 'application-preview-build'
  const detail = await readFile(join(logs, stage + '.log'), 'utf8')
  assert.ok((afterBreg
    ? /Synthetic preview initialization refusal\./
    : buildFailure.diagnostic).test(detail),
  'The owner-only log did not contain the expected diagnostic.')

  let listenersClosed = 0
  if (afterBreg) {
    const observed = JSON.parse(await readFile(marker, 'utf8'))
    assert.equal(observed.runId, runId)
    for (const file of observed.credentialFiles) {
      assert.equal(dirname(file), join(state, runId))
      await assert.rejects(stat(file), { code: 'ENOENT' })
    }
    assert.equal(observed.listeners.length, 5)
    await Promise.all(observed.listeners.map(assertClosed))
    listenersClosed = observed.listeners.length
  }
  await assert.rejects(stat(join(state, runId)), { code: 'ENOENT' })
  const stateEntries = await readdir(state, { withFileTypes: true })
  assert.ok(!stateEntries.some(entry => entry.isDirectory() && entry.name.startsWith('development-project-')),
    'Failed startup retained a new project state directory.')
  const [volumes, containers] = await Promise.all([
    docker('volume', 'ls', '-q', '--filter', 'label=org.registrystack.rstack.state-root=' + state),
    docker('ps', '-aq', '--filter', 'label=org.registrystack.rstack.dev-run=' + runId),
  ])
  assert.equal(volumes.trim(), '', 'A failed start retained a new managed volume.')
  assert.equal(containers.trim(), '', 'A failed start retained a managed PostgreSQL container.')
  return { name: afterBreg ? 'post-breg-startup-refusal' : buildFailure.name + '-refusal', readyUrl: false,
    listenersClosed, credentialFile: false, newDatabaseState: false }
}
