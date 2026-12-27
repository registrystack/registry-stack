import { strict as assert } from 'node:assert'
import { once } from 'node:events'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { onFreePorts, PortTakenError, previewReady, spawnPreview } from './preview-process.mjs'

// A stand-in for a built preview: it serves on PORT, or fails with FAILURE.
async function artifact(t) {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-process-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'run.mjs'), `
    import { createServer } from 'node:http'
    if (process.env.FAILURE) throw process.stderr.write(process.env.FAILURE + '\\n') && process.exit(1)
    createServer((_request, response) => response.end('ready'))
      .on('error', error => { process.stderr.write(error.message + '\\n'); process.exit(1) })
      .listen(Number(process.env.PORT), '127.0.0.1')
  `)
  return root
}

test('a preview whose port was taken after its release starts again on fresh ports', async t => {
  const root = await artifact(t)
  const tried = []
  const { run, response } = await onFreePorts(2, async (ports, release) => {
    assert.equal(new Set([...tried, ...ports]).size, tried.length + ports.length)
    tried.push(...ports)
    await release()
    if (tried.length === 2) {
      const accepted = []
      const thief = createServer(socket => accepted.push(socket))
      await once(thief.listen(ports[0], '127.0.0.1'), 'listening')
      t.after(() => {
        for (const socket of accepted) socket.destroy()
        return new Promise(resolve => thief.close(resolve))
      })
    }
    const run = spawnPreview(root, { PORT: String(ports[0]) })
    // The thief accepts connections and never answers, so only the exit ends this wait.
    return { run, response: await previewReady(run, 'http://127.0.0.1:' + ports[0], ports) }
  })
  try {
    assert.equal(await response.text(), 'ready')
    assert.equal(tried.length, 4)
  } finally {
    await run.stop()
  }
})

test('any other start failure ends the fixture with the message of the process', async t => {
  const root = await artifact(t)
  const occupied = 'listen EADDRINUSE: address already in use 127.0.0.1:9'
  for (const failure of ['Cannot initialize preview function draft.', occupied]) {
    let starts = 0
    await assert.rejects(onFreePorts(1, async ([port], release) => {
      starts++
      await release()
      await previewReady(spawnPreview(root, { FAILURE: failure }), 'http://127.0.0.1:' + port, [port])
    }), error => !(error instanceof PortTakenError) && error.message === failure)
    assert.equal(starts, 1)
  }
})
