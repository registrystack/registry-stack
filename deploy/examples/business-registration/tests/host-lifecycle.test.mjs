import assert from 'node:assert/strict'
import { fork } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { access, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer, request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import { bundleDigest } from '../host.mjs'

const executable = fileURLToPath(new URL('../host.mjs', import.meta.url))
const entry = 'functions/check.mjs'
// Bounds a host that hangs. Every wait below ends on an event of the host.
const stuck = 60_000

test('stopping a pinned host during import releases its Unix socket for restart', { timeout: stuck }, async t => {
  const root = await mkdtemp(join(tmpdir(), 'life-'))
  t.after(() => rm(root, { recursive: true }))
  const socketPath = join(root, 'host.sock')
  const bundle = join(root, 'bundle')
  await mkdir(join(bundle, 'functions'), { recursive: true })
  await mkdir(join(bundle, 'web'))
  await writeFile(join(bundle, 'web/index.html'), 'page')
  const declarationDigest = 'a'.repeat(64)
  const manifest = JSON.stringify({
    declarationDigest, serviceId: 'lifecycle-proof', preview: { page: '/' }, staticOutput: 'web',
    functions: [{
      id: 'check', entry, secrets: [], timeoutSeconds: 5, bodyBytes: 1024, concurrency: { perCaller: 2, total: 2 },
    }],
  })
  await writeFile(join(bundle, 'manifest.json'), manifest)
  await writeFile(join(bundle, entry), `
    process.send('initializing')
    await new Promise(() => {})
  `)
  const env = {
    TMPDIR: tmpdir(), REGISTRY_FUNCTIONS_BUNDLE: bundle, REGISTRY_FUNCTIONS_BUNDLE_SHA256: await bundleDigest(bundle),
    REGISTRY_FUNCTIONS_PUBLIC_ORIGIN: 'https://apply.example.test',
    REGISTRY_FUNCTIONS_PRODUCTS_URL: '127.0.0.1:8130', REGISTRY_FUNCTIONS_LISTEN: 'unix:' + socketPath,
    REGISTRY_FUNCTIONS_MANIFEST_SHA256: createHash('sha256').update(manifest).digest('hex'),
    REGISTRY_FUNCTIONS_DECLARATION_SHA256: declarationDigest,
  }
  for (const signal of ['SIGTERM', 'SIGINT']) {
    const child = fork(executable, [], { silent: true, execArgv: [], env })
    t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL') })
    const closed = once(child, 'close')
    const [phase] = await Promise.race([once(child, 'message'), closed])
    assert.equal(phase, 'initializing')
    await access(socketPath)
    child.kill(signal)
    const status = await closed
    await assert.rejects(access(socketPath), { code: 'ENOENT' })
    assert.deepEqual(status, [0, null])
  }
})

for (const fault of ['throw', 'reject']) {
  test(`an unhandled ${fault} drains the host and exits nonzero`, { timeout: stuck }, async t => {
    const root = await mkdtemp(join(tmpdir(), 'life-'))
    const socketPath = root + '.sock'
    t.after(() => Promise.all([rm(root, { recursive: true }), rm(socketPath, { force: true })]))
    await mkdir(join(root, 'functions'))
    await mkdir(join(root, 'web'))
    await writeFile(join(root, 'web/index.html'), 'page')
    await writeFile(join(root, 'manifest.json'), JSON.stringify({
      declarationDigest: 'a'.repeat(64), serviceId: 'lifecycle-proof', preview: { page: '/' }, staticOutput: 'web',
      functions: [{
        id: 'check', entry, secrets: [], timeoutSeconds: 5, bodyBytes: 1024, concurrency: { perCaller: 2, total: 2 },
      }],
    }))
    await writeFile(join(root, entry), `
      import process from 'node:process'
      const held = Promise.withResolvers()
      process.on('message', instruction => {
        if (instruction === 'release') held.resolve()
        if (instruction === 'throw') setImmediate(() => { throw new Error('private fault text') })
        if (instruction === 'reject') Promise.reject(new Error('private fault text'))
      })
      export default {
        name: 'check',
        async handle(request) {
          if (await request.text() === 'hold') {
            process.send('entered')
            await held.promise
          }
          return new Response('finished')
        },
        notStarted() {
          return Response.json({ code: 'function.not-started' }, { status: 503, headers: { 'retry-after': '1' } })
        },
      }
    `)
    const child = fork(executable, [], {
      silent: true, execArgv: [],
      env: {
        TMPDIR: tmpdir(), REGISTRY_FUNCTIONS_BUNDLE: root, REGISTRY_FUNCTIONS_BUNDLE_SHA256: await bundleDigest(root),
        REGISTRY_FUNCTIONS_PUBLIC_ORIGIN: 'https://apply.example.test',
        REGISTRY_FUNCTIONS_PRODUCTS_URL: '127.0.0.1:8130', REGISTRY_FUNCTIONS_LISTEN: 'unix:' + socketPath,
      },
    })
    t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL') })
    const exit = once(child, 'exit')
    const errors = []
    const lines = createInterface({ input: child.stderr })
    lines.on('line', line => errors.push(line))
    const call = body => new Promise((resolve, reject) => {
      const sent = request({ socketPath, path: '/api/functions/check', method: 'POST' }, async reply => {
        try {
          const chunks = []
          for await (const chunk of reply) chunks.push(chunk)
          resolve([reply.statusCode, reply.headers['retry-after'], Buffer.concat(chunks).toString()])
        } catch (error) {
          reject(error)
        }
      })
      sent.on('error', reject)
      sent.end(body)
    })
    // The host does not announce that it serves. Until it answers, its socket is absent, bound but not
    // yet listening (ECONNREFUSED), or answers 503 while the page listener starts. A host that ends
    // instead fails here with its own message.
    let ended = false
    child.once('close', () => { ended = true })
    for (;;) {
      const answer = await call('ready').catch(error => {
        if (!['ENOENT', 'ECONNREFUSED', 'ECONNRESET'].includes(error.code)) throw error
      })
      assert.ok(!ended, `The host ended before it served: ${errors.join(' ')}`)
      if (answer && answer[0] !== 503) {
        assert.deepEqual(answer, [200, undefined, 'finished'])
        break
      }
      await new Promise(resolve => setTimeout(resolve, 20))
    }
    const entered = once(child, 'message')
    const inFlight = call('hold').catch(error => error)
    assert.equal((await entered)[0], 'entered')
    const faultReport = once(lines, 'line')
    child.send(fault)
    await faultReport
    assert.deepEqual(await call('refuse'), [503, '1', '{"code":"function.not-started"}'])
    child.send('release')
    assert.deepEqual(await inFlight, [200, undefined, 'finished'])
    assert.deepEqual(await exit, [1, null])
    assert.ok(errors.every(line => !line.includes('private fault text')))
  })
}

test('a declared store with no mapping stops the host before it listens and exits nonzero', { timeout: stuck }, async t => {
  const root = await mkdtemp(join(tmpdir(), 'life-store-'))
  const mounts = await mkdtemp(join(tmpdir(), 'life-store-mounts-'))
  const socketPath = root + '.sock'
  t.after(() => Promise.all([rm(root, { recursive: true }), rm(mounts, { recursive: true }), rm(socketPath, { force: true })]))
  await mkdir(join(root, 'functions'))
  await mkdir(join(root, 'web'))
  await writeFile(join(root, 'web/index.html'), 'page')
  await writeFile(join(root, 'manifest.json'), JSON.stringify({
    declarationDigest: 'a'.repeat(64), serviceId: 'lifecycle-proof', preview: { page: '/' }, staticOutput: 'web',
    store: { collections: ['leases'] },
    functions: [{
      id: 'check', entry, secrets: [], store: ['leases'], timeoutSeconds: 5, bodyBytes: 1024,
      concurrency: { perCaller: 2, total: 2 },
    }],
  }))
  await writeFile(join(root, entry), "export default { name: 'check', handle: () => new Response(null), notStarted: () => new Response(null) }")
  const child = fork(executable, [], {
    silent: true, execArgv: [],
    env: {
      TMPDIR: tmpdir(), REGISTRY_FUNCTIONS_BUNDLE: root, REGISTRY_FUNCTIONS_BUNDLE_SHA256: await bundleDigest(root),
      REGISTRY_FUNCTIONS_PUBLIC_ORIGIN: 'https://apply.example.test',
      REGISTRY_FUNCTIONS_PRODUCTS_URL: '127.0.0.1:8130', REGISTRY_FUNCTIONS_LISTEN: 'unix:' + socketPath,
      REGISTRY_FUNCTIONS_CONNECTIONS_DIR: mounts, REGISTRY_FUNCTIONS_SECRETS_DIR: mounts,
    },
  })
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL') })
  // The close event follows the end of the child's output.
  const closed = once(child, 'close')
  const errors = []
  createInterface({ input: child.stderr }).on('line', line => errors.push(line))
  assert.deepEqual(await closed, [1, null])
  assert.deepEqual(errors, ['The service store is missing a valid mapping file.'])
  await assert.rejects(access(socketPath), { code: 'ENOENT' })
})

test('a host that cannot open its page listener ends, whatever its imported functions still hold', { timeout: stuck }, async t => {
  const root = await mkdtemp(join(tmpdir(), 'life-pages-'))
  const socketPath = root + '.sock'
  t.after(() => Promise.all([rm(root, { recursive: true }), rm(socketPath, { force: true })]))
  const pages = createServer()
  await new Promise((resolve, reject) => {
    // The port is taken either way, by this test or by another program.
    pages.once('error', error => error.code === 'EADDRINUSE' ? resolve() : reject(error))
    pages.listen(8200, '127.0.0.1', resolve)
  })
  t.after(() => new Promise(resolve => pages.close(resolve)))
  await mkdir(join(root, 'functions'))
  await mkdir(join(root, 'web'))
  await writeFile(join(root, 'web/index.html'), 'page')
  await writeFile(join(root, 'manifest.json'), JSON.stringify({
    declarationDigest: 'a'.repeat(64), serviceId: 'lifecycle-proof', preview: { page: '/' }, staticOutput: 'web',
    functions: [{
      id: 'check', entry, secrets: [], timeoutSeconds: 5, bodyBytes: 1024, concurrency: { perCaller: 2, total: 2 },
    }],
  }))
  await writeFile(join(root, entry), `
    setInterval(() => {}, 60_000)
    export default { name: 'check', handle: () => new Response(null), notStarted: () => new Response(null) }
  `)
  const child = fork(executable, [], {
    silent: true, execArgv: [],
    env: {
      TMPDIR: tmpdir(), REGISTRY_FUNCTIONS_BUNDLE: root, REGISTRY_FUNCTIONS_BUNDLE_SHA256: await bundleDigest(root),
      REGISTRY_FUNCTIONS_PUBLIC_ORIGIN: 'https://apply.example.test',
      REGISTRY_FUNCTIONS_PRODUCTS_URL: '127.0.0.1:8130', REGISTRY_FUNCTIONS_LISTEN: 'unix:' + socketPath,
    },
  })
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL') })
  const closed = once(child, 'close')
  const errors = []
  createInterface({ input: child.stderr }).on('line', line => errors.push(line))
  assert.deepEqual(await closed, [1, null])
  assert.deepEqual(errors, [
    'The reference host could not load its checked bundle or start its private listeners. (EADDRINUSE)',
  ])
  await assert.rejects(access(socketPath), { code: 'ENOENT' })
})
