import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { runInNewContext } from 'node:vm'
import { eventually } from '../../../../examples/business-registration/tests/live-function-faults.mjs'
import { functionStreamLogsMatch } from '../../../../examples/business-registration/tests/live-function-streams.mjs'
import { callPage } from './browser-request.mjs'

const page = { evaluate: (fn, args) => fn(args) }
const origin = 'https://example.test:31415'
const config = '/input'
const applicationSelector = 'app.kubernetes.io/instance=preview,app.kubernetes.io/component=application'
const calls = {
  'disconnect-stream': 'a'.repeat(32), 'disconnect-stream-reopened': 'b'.repeat(32),
  'late-product-stream': 'c'.repeat(32), 'late-product-stream-opt-in': 'd'.repeat(32),
}

function runStreamProof(overrides) {
  const browser = readFileSync(new URL('browser.mjs', import.meta.url), 'utf8')
  const start = browser.indexOf('const registrar = await signIn(')
  const end = browser.indexOf('const manifest =', start)
  assert.ok(start > 0 && end > start)
  return runInNewContext('(async () => {\n' + browser.slice(start, end) + '})()', {
    origin, config, URL, namespace: 'trial', applicationSelector, eventually, functionStreamLogsMatch,
    signIn: async () => ({ page }), proveFunctionStreams: async () => calls,
    console: { log: () => assert.fail('Unexpected proof output.'), error: () => assert.fail('Unexpected diagnostic.') },
    ...overrides,
  })
}

test('the chart requires the stream proof with the signed-in registrar cookies for each function URL', async () => {
  const paths = ['/api/functions/large-download', '/api/functions/sse-answer']
  const context = {
    async cookies(...urls) {
      const path = paths.shift()
      assert.ok(path && urls.length === 1 && urls[0] === origin + path)
      return [{ name: 'session', value: 'synthetic' }, { name: 'route', value: path }]
    },
  }
  const failure = new Error('Stream fixture unavailable.')
  const proof = runStreamProof({
    signIn: async () => ({ page: { context: () => context } }),
    async proveFunctionStreams(options) {
      assert.ok(Number(options.appPort) === 31415 && options.config === config)
      for (const path of [...paths]) {
        assert.ok(await options.cookieHeader(path) === 'session=synthetic; route=' + path)
      }
      throw failure
    },
  })
  await assert.rejects(proof, error => error === failure)
  assert.equal(paths.length, 0)
})

test('the chart waits for both disconnects in one current application log snapshot', async () => {
  const disconnect = callId => ['stream started', 'signal aborted', 'stream cancelled'].map(message =>
    JSON.stringify({ function: 'disconnect-stream', callId, level: 'info', message }))
  const lines = [
    JSON.stringify({
      function: 'late-product-stream', callId: calls['late-product-stream'],
      level: 'error', message: 'Declare limits.stream.productCalls',
    }),
    ...disconnect(calls['disconnect-stream']),
    JSON.stringify({ function: 'disconnect-stream', caller: 'page', status: 200 }),
    ...disconnect(calls['disconnect-stream-reopened']),
  ]
  const reads = []
  await runStreamProof({
    execFileSync(command, args, options) {
      reads.push({ command, args, options })
      return (reads.length === 1 ? lines.slice(0, -1) : lines).join('\n')
    },
  })
  assert.equal(reads.length, 2)
  for (const { command, args, options } of reads) {
    assert.equal(command, 'kubectl')
    assert.deepEqual([...args], ['-n', 'trial', 'logs', '-l', applicationSelector, '--all-containers', '--tail=-1'])
    assert.deepEqual([...options.stdio], ['ignore', 'pipe', 'ignore'])
    assert.ok(options.timeout > 0)
  }
})

test('failed or incomplete application logs stop the chart proof without disclosing output', async () => {
  const failure = Object.assign(new Error('private command error'), {
    status: 1, stdout: 'private log', stderr: 'private diagnostic',
  })
  for (const [execFileSync, message] of [
    [() => { throw failure }, 'Could not collect application logs.'],
    [() => failure.stdout, 'The application logs did not confirm the streamed calls.'],
  ]) {
    await assert.rejects(runStreamProof({
      execFileSync, eventually: (check, detail) => eventually(check, detail, 1),
    }), error => error.message === message && !error.cause && !error.stdout && !error.stderr)
  }
})

test('Casework claims are bodyless POSTs with a revision and idempotency key', async t => {
  const url = 'https://127.0.0.1/casework/v1/review-tasks/task/claim?accessProfile=staff'
  const fetch = t.mock.method(globalThis, 'fetch', async (path, options) => {
    const request = new Request(path, options)
    return Response.json({}, { status: request.method === 'POST' && !await request.text() ? 200 : 400 })
  })

  const result = await callPage(page, url, { method: 'POST', match: '"7"' })

  assert.equal(result.status, 200)
  const [path, options] = fetch.mock.calls[0].arguments
  const request = new Request(path, options)
  assert.equal(request.headers.get('content-type'), null)
  assert.equal(request.headers.get('if-match'), '"7"')
  assert.match(request.headers.get('idempotency-key'), /^[0-9a-f-]{36}$/u)
  assert.equal(request.headers.get('registry-client'), 'page')
})
