import assert from 'node:assert/strict'
import { mkdtemp, mkdir, rename, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { memoryStore } from '../../functions/store.ts'
import { createFunctionGenerations } from '../function-generation.mjs'
import { livenessLimit } from './preview-process.mjs'

for (const sandboxed of [true, false]) {
  test('function generations drain calls and retain the last good child (' + (sandboxed ? 'Bubblewrap' : 'portable') + ')',
    t => exerciseGenerations(t, sandboxed))
}

// A pointer is accepted only as an owner-only regular file. These generations
// run no functions, so a loaded generation is visible as the current id alone.
async function pointerFixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'rstack-pointer-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const pointer = join(root, 'functions-generation.json')
  const diagnostics = []
  const generations = createFunctionGenerations({
    childEntry: fileURLToPath(new URL('../function-child.mjs', import.meta.url)),
    pointer,
    async load() { return { functions: [] } },
    log: line => diagnostics.push(line),
  })
  t.after(() => generations.close())
  await generations.start()
  // Another user's file: the supervisor never writes here.
  const foreign = join(root, 'foreign.json')
  await writeFile(foreign, JSON.stringify({ generation: 2 }), { mode: 0o600 })
  const place = async (make) => {
    const staged = join(root, 'pointer.' + Math.random().toString(36).slice(2))
    await make(staged)
    await rename(staged, pointer)
  }
  return { pointer, foreign, diagnostics, generations, place }
}

test('a function generation pointer that is not an owner-only file is refused', async t => {
  const { foreign, diagnostics, generations, place } = await pointerFixture(t)
  await place(staged => symlink(foreign, staged))
  await generations.refresh()
  assert.equal(generations.current().id, 1)
  assert.deepEqual(diagnostics, ['Expected an owner-only preview function generation pointer.'])
  await place(staged => writeFile(staged, JSON.stringify({ generation: 2 }), { mode: 0o640 }))
  await generations.refresh()
  assert.equal(generations.current().id, 1)
  await place(staged => writeFile(staged, JSON.stringify({ generation: 2 }), { mode: 0o600 }))
  await generations.refresh()
  assert.equal(generations.current().id, 2)
})

test('a pointer swapped for a link between its check and its read is not followed', async t => {
  const { foreign, generations, place } = await pointerFixture(t)
  let swapping = true
  const swapper = (async () => {
    while (swapping) {
      await place(staged => writeFile(staged, JSON.stringify({ generation: 1 }), { mode: 0o600 }))
      await place(staged => symlink(foreign, staged))
    }
  })()
  try {
    for (let attempt = 0; attempt < 3000 && generations.current().id === 1; attempt++) await generations.refresh()
  } finally {
    swapping = false
    await swapper
  }
  assert.equal(generations.current().id, 1, 'The linked file was read as the pointer.')
})

async function exerciseGenerations(t, sandboxed) {
  if (!sandboxed) {
    const platform = Object.getOwnPropertyDescriptor(process, 'platform')
    Object.defineProperty(process, 'platform', { ...platform, value: 'darwin' })
    t.after(() => Object.defineProperty(process, 'platform', platform))
  }
  const root = await mkdtemp(join(tmpdir(), 'preview-generation-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const files = ['host-key', 'actor-token', 'other-function-secret'].map(name => join(root, name))
  for (const file of files) await writeFile(file, 'disposable fixture', { mode: 0o600 })
  const build = async (id, source) => {
    const directory = join(root, 'generation-' + id)
    await mkdir(directory)
    const module = join(directory, 'draft.mjs')
    await writeFile(module, source)
    return module
  }
  const certificate = join(root, 'test ca.crt')
  await writeFile(certificate, 'disposable CA')
  const moduleSource = label => `
    import { readFile } from 'node:fs/promises'
    export default {
      name: 'draft',
      notStarted() {},
      async handle(request, host) {
        if (request.url.endsWith('/deadline')) return new Promise(() => {})
        // Simulate the binding expiring its own clock, allowing for IPC time.
        const remaining = Number(request.headers.get('registry-call-timeout'))
        if (request.url.endsWith('/timeout')) {
          await new Promise(resolve => setTimeout(resolve, remaining + 50))
          return Response.json({ code: 'function.timeout', remaining }, { status: 504 })
        }
        if (request.url.endsWith('/cut')) {
          return new Response(new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('first'))
              setTimeout(() => controller.error(new DOMException('Time expired', 'TimeoutError')), remaining + 50)
            }
          }))
        }
        if (request.url.endsWith('/idle') || request.url.endsWith('/active')) {
          return new Response(new ReadableStream({
            start(controller) { controller.enqueue(new Uint8Array([1])) },
            async pull(controller) {
              if (request.url.endsWith('/idle')) return new Promise(() => {})
              await new Promise(resolve => setTimeout(resolve, 500))
              controller.enqueue(new Uint8Array([1]))
            }
          }, { highWaterMark: 0 }))
        }
        const denied = ${sandboxed} ? await Promise.all(${JSON.stringify([...files, certificate])}.map(async file => {
          try { await readFile(file); return false }
          catch (error) { return ['ENOENT', 'EACCES', 'ERR_ACCESS_DENIED'].includes(error.code) }
        })) : null
        host.log({ level: 'info', callId: 'fixture', message: 'entered ${label}' })
        const answer = { label: '${label}', denied, secret: host.secrets.own,
          connection: host.connections.own.port,
          secrets: Object.keys(host.secrets), connections: Object.keys(host.connections),
          argv: process.execArgv,
          environment: process.env.RSTACK_FIXTURE,
          auth: request.headers.has('authorization'), method: request.method, input: await request.text() }
        return new Response(new ReadableStream({
          async start(controller) {
            if (request.url.endsWith('/long')) await new Promise(resolve => setTimeout(resolve, 600))
            if (request.url.endsWith('/stream')) {
              controller.enqueue(new TextEncoder().encode('first'))
              // Simulate work until the total deadline, then a pending release.
              const { stream, timeoutSeconds } = host.limits
              setTimeout(() => host.log({ level: 'info', message: 'released' }),
                remaining + (stream.maximumSeconds - timeoutSeconds) * 1000 + 100)
              // Outlast even the two-second margin on the first-byte deadline.
              await new Promise(resolve => setTimeout(resolve, 5250))
            }
            controller.enqueue(new TextEncoder().encode(JSON.stringify(answer)))
            controller.close()
          }
        }), { status: 201, headers: [['set-cookie', 'a=1'], ['set-cookie', 'b=2']] })
      }
    }
  `
  const paths = new Map([
    [1, await build(1, moduleSource('old'))],
    [2, await build(2, moduleSource('new'))],
    [3, await build(3, 'export default {')],
    [4, await build(4, moduleSource('replacement'))],
    // This valid module fails initialization only inside the sandbox. A retry in
    // a plain child would accept it and incorrectly replace the last good child.
    [5, await build(5, 'if (process.permission) throw new Error("sandboxed fixture");\n' + moduleSource('retry'))],
    [6, await build(6, moduleSource('latest'))],
  ])
  const streamLimits = {
    timeoutSeconds: 3, bodyBytes: 4096,
    stream: { idleSeconds: 6, maximumSeconds: 8, productCalls: false },
  }
  const limitsFor = generation => {
    if (generation === 4) return streamLimits
    if (generation === 6) return {
      timeoutSeconds: 3, bodyBytes: 4096,
      stream: { idleSeconds: 1, maximumSeconds: 5, productCalls: false },
    }
    return { timeoutSeconds: 30, bodyBytes: 4096 }
  }
  const { promise: entered, resolve: onEntered } = Promise.withResolvers()
  const released = Promise.withResolvers()
  const diagnostics = []
  const generations = createFunctionGenerations({
    childEntry: fileURLToPath(new URL('../function-child.mjs', import.meta.url)),
    pointer: join(root, 'functions-generation.json'),
    async onSandbox(availability) {
      if (sandboxed && availability !== 'bubblewrap') throw new Error('test sandbox unavailable: ' + availability)
      assert.equal(availability, sandboxed ? 'bubblewrap' : 'requires-linux')
    },
    async load(generation) {
      return {
        functions: [{
          // Even when a caller supplies a CA path, the sandboxed child receives
          // neither a CA bind mount nor an --allow-fs-read permission for it.
          name: 'draft', module: paths.get(generation), caFiles: [certificate],
          host: {
            limits: limitsFor(generation),
            secrets: { own: 'local fixture' }, connections: { own: { kind: 'tcp', host: 'localhost', port: 4321 } },
          },
          log: line => {
            if (line.message === 'entered old') onEntered()
            if (line.message === 'released') released.resolve()
          },
        }],
      }
    },
    log: line => diagnostics.push(line),
  })
  t.after(() => generations.close())
  const publish = async generation => {
    const staged = join(root, 'pointer.tmp')
    await writeFile(staged, JSON.stringify({ generation }), { mode: 0o600 })
    await rename(staged, join(root, 'functions-generation.json'))
    await generations.refresh()
  }
  const saved = process.env.RSTACK_FIXTURE
  process.env.RSTACK_FIXTURE = 'retained environment'
  try {
    try {
      await generations.start()
    } catch (error) {
      if (sandboxed && error.message.startsWith('test sandbox unavailable:')) {
        t.skip(error.message)
        return
      }
      throw error
    }
    const call = (path = '', remaining) => {
      const { id, handlers } = generations.current()
      const { timeoutSeconds, bodyBytes } = limitsFor(id)
      const request = new Request('http://127.0.0.1/api/functions/draft' + path, { method: 'PUT', body: 'probe' })
      return handlers.get('draft').handle(request, remaining ?? timeoutSeconds * 1000, bodyBytes)
    }
    const beforeFirstByte = async () => {
      const answer = await call('/timeout', 1000)
      assert.equal(answer.status, 504)
      const { code, remaining } = await answer.json()
      assert.equal(code, 'function.timeout')
      assert.ok(remaining > 0 && remaining <= 1000)
    }
    const old = call('/long')
    await entered
    await publish(2)
    const next = await call()
    assert.equal(next.status, 201)
    assert.deepEqual(next.headers.getSetCookie(), ['a=1', 'b=2'])
    const expected = { denied: sandboxed ? [true, true, true, true] : null,
      secrets: ['own'], connections: ['own'],
      argv: sandboxed ? ['--permission', '--allow-fs-read=/child.mjs', '--allow-fs-read=/function.mjs'] : [],
      secret: 'local fixture', connection: 4321,
      auth: false, method: 'PUT', input: 'probe' }
    assert.deepEqual(await next.json(), { label: 'new', ...expected })
    assert.deepEqual(await (await old).json(), { label: 'old', ...expected })
    await publish(3)
    assert.equal(generations.current().id, 2)
    assert.deepEqual(await (await call()).json(), { label: 'new', ...expected })
    assert.match(diagnostics.join('\n'), /generation 3/u)
    await t.test('the binding answers a plain timeout before the first byte', beforeFirstByte)
    await t.test('the binding cuts a plain answer after the first write', async () => {
      const reader = (await call('/cut', 1000)).body.getReader()
      assert.equal(new TextDecoder().decode((await reader.read()).value), 'first')
      await assert.rejects(reader.read(), { message: 'The preview function child could not complete its request.' })
    })
    const oldChild = generations.current().handlers.get('draft')
    const timedOut = assert.rejects(oldChild.handle(
      new Request('http://127.0.0.1/api/functions/draft/deadline'), 300, 4096), { name: 'TimeoutError' })
    await publish(4)
    assert.deepEqual(await (await call()).json(), { label: 'replacement', ...expected })
    await timedOut
    if (sandboxed) {
      await publish(5)
      assert.equal(generations.current().id, 4)
      assert.match(diagnostics.join('\n'), /generation 5.*Cannot initialize preview function draft/u)
      assert.deepEqual(await (await call()).json(), { label: 'replacement', ...expected })
    }

    await t.test('the binding answers a declared stream timeout before the first byte', beforeFirstByte)
    await t.test('a declared stream survives reload beyond its first-byte deadline', async () => {
      const firstByteMs = streamLimits.timeoutSeconds * 1000
      const started = performance.now()
      const reader = (await call('/stream')).body.getReader()
      const decoder = new TextDecoder()
      assert.equal(decoder.decode((await reader.read()).value), 'first')
      assert.ok(performance.now() - started < firstByteMs, 'first chunk arrived within the first-byte budget')
      await publish(6)
      assert.equal(generations.current().id, 6)
      const second = await reader.read()
      assert.ok(performance.now() - started > firstByteMs, 'second chunk arrived after the first-byte deadline')
      assert.deepEqual(JSON.parse(decoder.decode(second.value)), { label: 'replacement', ...expected })
      assert.equal((await reader.read()).done, true)
    })

    // The child ignores its clocks. Only 300 ms of the original 3 seconds remain.
    for (const [path, expectedMs] of [['/deadline', 2300], ['/idle', 3000], ['/active', 4300]]) {
      await t.test('the watchdog bounds a declared stream at ' + path, async () => {
        const started = performance.now()
        await assert.rejects(async () => (await call(path, 300)).arrayBuffer(), { name: 'TimeoutError' })
        const elapsed = performance.now() - started
        assert.ok(elapsed >= expectedMs - 250 && elapsed < expectedMs + 1000, String(elapsed))
      })
    }
    await t.test('reload leaves time for work and release after the answer', { timeout: livenessLimit }, () => released.promise)
  } finally {
    if (saved === undefined) delete process.env.RSTACK_FIXTURE
    else process.env.RSTACK_FIXTURE = saved
  }
}

// A module that calls the host side of the store as the binding does, so a
// test sees what the dev parent answers for each operation.
const storeModule = name => `
  export default {
    name: ${JSON.stringify(name)},
    notStarted() {},
    async handle(request, host) {
      if (!Object.hasOwn(host, 'store')) return Response.json({ store: false })
      const { operation, collection, args } = await request.json()
      try {
        return Response.json({ result: await host.store[operation](collection, ...args) })
      } catch (error) {
        return Response.json({ failed: error.message })
      }
    }
  }
`

// Each run owns one memory store for its service: run.mjs makes it once per
// process, so a restart starts from an empty store.
async function storeGenerations(t, store) {
  const platform = Object.getOwnPropertyDescriptor(process, 'platform')
  Object.defineProperty(process, 'platform', { ...platform, value: 'darwin' })
  t.after(() => Object.defineProperty(process, 'platform', platform))
  const root = await mkdtemp(join(tmpdir(), 'preview-store-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const listed = { writer: ['leases'], reader: ['leases', 'cursors'], plain: undefined }
  const modules = {}
  for (const name of Object.keys(listed)) {
    modules[name] = join(root, name + '.mjs')
    await writeFile(modules[name], storeModule(name))
  }
  const generations = createFunctionGenerations({
    childEntry: fileURLToPath(new URL('../function-child.mjs', import.meta.url)),
    pointer: join(root, 'functions-generation.json'),
    store,
    async load() {
      return {
        functions: Object.entries(listed).map(([name, collections]) => ({
          name, module: modules[name],
          ...(collections === undefined ? {} : { store: collections }),
          host: { limits: { timeoutSeconds: 30, bodyBytes: 4096 }, secrets: {}, connections: {} },
          log() {},
        })),
      }
    },
  })
  t.after(() => generations.close())
  await generations.start()
  const call = async (name, operation, collection, ...args) => {
    const request = new Request('http://127.0.0.1/api/functions/' + name, {
      method: 'POST', body: JSON.stringify({ operation, collection, args }),
    })
    const answer = await generations.current().handlers.get(name).handle(request, 30_000, 4096)
    assert.equal(answer.status, 200)
    return answer.json()
  }
  const reload = async generation => {
    const staged = join(root, 'pointer.tmp')
    await writeFile(staged, JSON.stringify({ generation }), { mode: 0o600 })
    await rename(staged, join(root, 'functions-generation.json'))
    await generations.refresh()
    assert.equal(generations.current().id, generation)
  }
  return { call, reload, close: () => generations.close() }
}

test('functions of one service share the dev store and it survives a function reload', async t => {
  const { call, reload } = await storeGenerations(t, memoryStore())
  const { result: version } = await call('writer', 'put', 'leases', 'job-1', '"held"', { ifAbsent: true, ttlMs: 60_000 })
  assert.equal(typeof version, 'string')
  assert.deepEqual(await call('writer', 'put', 'leases', 'job-1', '"again"', { ifAbsent: true }), { result: null })
  const { result: seen } = await call('reader', 'get', 'leases', 'job-1')
  assert.equal(seen.value, '"held"')
  assert.equal(seen.version, version)
  assert.equal(typeof seen.expiresAt, 'number')
  await reload(2)
  assert.deepEqual((await call('reader', 'list', 'leases', { limit: 10 })).result.entries.map(entry => [entry.key, entry.value]),
    [['job-1', '"held"']])
  assert.deepEqual(await call('writer', 'delete', 'leases', 'job-1', { ifVersion: version }), { result: true })
  assert.deepEqual(await call('reader', 'get', 'leases', 'job-1'), { result: null })
})

test('a function reaches only the store collections it lists', async t => {
  const { call } = await storeGenerations(t, memoryStore())
  assert.deepEqual(await call('plain', 'get', 'leases', 'job-1'), { store: false })
  const refused = { failed: 'The dev store refused the operation.' }
  assert.deepEqual(await call('writer', 'put', 'cursors', 'feed', '1', {}), refused)
  assert.deepEqual(await call('reader', 'get', 'cursors', 'feed'), { result: null })
  // The dev parent keeps storage only. A malformed host call fails the operation and nothing else.
  assert.deepEqual(await call('writer', 'put', 'leases', 'job-1', '"held"'), refused)
  assert.deepEqual(await call('reader', 'list', 'leases', { limit: 10 }), { result: { entries: [] } })
})

test('a restarted run starts from an empty dev store', async t => {
  const first = await storeGenerations(t, memoryStore())
  await first.call('writer', 'put', 'leases', 'job-1', '"held"', {})
  await first.close()
  const second = await storeGenerations(t, memoryStore())
  assert.deepEqual(await second.call('reader', 'get', 'leases', 'job-1'), { result: null })
})
