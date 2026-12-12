import assert from 'node:assert/strict'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { replaceFile } from './service-preview-session-probes.mjs'
import { command } from './test-service-previews.mjs'

test('a watched source stays intact until the whole edit is ready', async t => {
  const root = await mkdtemp(join(tmpdir(), 'preview-save-'))
  t.after(() => rm(root, { recursive: true }))
  const source = join(root, 'title.txt')
  await writeFile(source, 'original')
  async function* edit() {
    yield 'first'
    assert.equal(await readFile(source, 'utf8'), 'original')
    assert.deepEqual((await readdir(root)).filter(name => !name.startsWith('.')), ['title.txt'])
    yield ' second'
  }
  await replaceFile(source, edit())
  assert.equal(await readFile(source, 'utf8'), 'first second')
  assert.deepEqual(await readdir(root), ['title.txt'])
})

test('a failed dev start reports the tail of each output stream', async () => {
  const script = `
    process.stdout.write('discarded' + 'a'.repeat(5000) + 'output-end')
    process.stderr.write('discarded' + 'b'.repeat(5000) + 'error-end')
    process.exitCode = 1
  `
  await assert.rejects(command(process.execPath, ['-e', script, 'dev', 'start']), error => {
    assert.match(error.message, /dev start failed \(1\)/u)
    const [, stdout, stderr] = error.message.split(/\n(?:stdout|stderr):\n/u)
    assert.equal(Buffer.byteLength(stdout), 4096)
    assert.equal(Buffer.byteLength(stderr), 4096)
    assert.ok(stdout.endsWith('output-end'))
    assert.ok(stderr.endsWith('error-end'))
    assert.doesNotMatch(error.message, /discarded/u)
    return true
  })
})
