import assert from 'node:assert/strict'
import { mkdtemp, mkdir, rename, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createFunctionGenerations } from '../function-generation.mjs'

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
        const denied = ${sandboxed} ? await Promise.all(${JSON.stringify(files)}.map(async file => {
          try { await readFile(file); return false }
          catch (error) { return ['ENOENT', 'EACCES', 'ERR_ACCESS_DENIED'].includes(error.code) }
        })) : null
        host.log({ level: 'info', callId: 'fixture', message: 'entered ${label}' })
        const answer = { label: '${label}', denied, secret: host.secrets.own,
          connection: host.connections.own.port,
          secrets: Object.keys(host.secrets), connections: Object.keys(host.connections),
          argv: process.execArgv, certificate: await readFile(${JSON.stringify(certificate)}, 'utf8'),
          environment: process.env.RSTACK_FIXTURE,
          auth: request.headers.has('authorization'), method: request.method, input: await request.text() }
        return new Response(new ReadableStream({
          async start(controller) {
            if (request.url.endsWith('/long')) await new Promise(resolve => setTimeout(resolve, 600))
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
  ])
  const { promise: entered, resolve: onEntered } = Promise.withResolvers()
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
          name: 'draft', module: paths.get(generation), caFiles: [certificate],
          host: { secrets: { own: 'local fixture' }, connections: { own: { kind: 'tcp', host: 'localhost', port: 4321 } } },
          log: line => { if (line.message === 'entered old') onEntered() },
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
    const call = (path = '') => generations.current().handlers.get('draft').handle(
      new Request('http://127.0.0.1/api/functions/draft' + path, { method: 'PUT', body: 'probe' }), 2000, 4096)
    const old = call('/long')
    await entered
    await publish(2)
    const next = await call()
    assert.equal(next.status, 201)
    assert.deepEqual(next.headers.getSetCookie(), ['a=1', 'b=2'])
    const expected = { denied: sandboxed ? [true, true, true] : null,
      secrets: ['own'], connections: ['own'],
      argv: sandboxed ? ['--permission', '--allow-fs-read=/child.mjs', '--allow-fs-read=/function.mjs',
        '--allow-fs-read=' + certificate] : [], secret: 'local fixture', connection: 4321, certificate: 'disposable CA',
      auth: false, method: 'PUT', input: 'probe' }
    assert.deepEqual(await next.json(), { label: 'new', ...expected })
    assert.deepEqual(await (await old).json(), { label: 'old', ...expected })
    await publish(3)
    assert.equal(generations.current().id, 2)
    assert.deepEqual(await (await call()).json(), { label: 'new', ...expected })
    assert.match(diagnostics.join('\n'), /generation 3/u)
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
  } finally {
    if (saved === undefined) delete process.env.RSTACK_FIXTURE
    else process.env.RSTACK_FIXTURE = saved
  }
}
