import assert from 'node:assert/strict'
import { mkdtemp, mkdir, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createFunctionGenerations } from '../function-generation.mjs'

test('function generations isolate custody, drain calls and retain the last good child', async t => {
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
        const denied = await Promise.all(${JSON.stringify(files)}.map(async file => {
          try { await readFile(file); return false }
          catch (error) { return ['ENOENT', 'EACCES', 'ERR_ACCESS_DENIED'].includes(error.code) }
        }))
        host.log({ level: 'info', callId: 'fixture', message: 'entered ${label}' })
        const answer = { label: '${label}', denied, secret: host.secrets.own,
          connection: host.connections.own.port, certificate: await readFile(${JSON.stringify(certificate)}, 'utf8'),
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
  ])
  const { promise: entered, resolve: onEntered } = Promise.withResolvers()
  const diagnostics = []
  const generations = createFunctionGenerations({
    childEntry: fileURLToPath(new URL('../function-child.mjs', import.meta.url)),
    pointer: join(root, 'functions-generation.json'),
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
    await generations.start()
    const call = (path = '') => generations.current().handlers.get('draft').handle(
      new Request('http://127.0.0.1/api/functions/draft' + path, { method: 'PUT', body: 'probe' }), 2000, 4096)
    const old = call('/long')
    await entered
    await publish(2)
    const next = await call()
    assert.equal(next.status, 201)
    assert.deepEqual(next.headers.getSetCookie(), ['a=1', 'b=2'])
    const expected = { denied: [true, true, true], secret: 'local fixture', connection: 4321, certificate: 'disposable CA',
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
  } finally {
    if (saved === undefined) delete process.env.RSTACK_FIXTURE
    else process.env.RSTACK_FIXTURE = saved
  }
})
