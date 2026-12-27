import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import test from 'node:test'
import { clearTimeout as cancel, setTimeout as schedule } from 'node:timers'
import { setTimeout as pause } from 'node:timers/promises'
import { isDeepStrictEqual } from 'node:util'
import { functionStreamLogsMatch, proveDisconnect, proveFunctionStreams } from './live-function-streams.mjs'
import { origin } from './reference-browser.mjs'
import { deterministicBytes, deterministicEncodedPayload } from './service-bundle.mjs'

const download = '/api/functions/large-download'
const events = '/api/functions/sse-answer'
const disconnect = '/api/functions/disconnect-stream'
const callId = '0123456789abcdef'.repeat(2)
const cookieHeader = async path => path === download ? 'synthetic=download' : 'synthetic=events'

const streamIds = {
  'late-product-stream': '4'.repeat(32),
  'late-product-stream-opt-in': '5'.repeat(32),
  'disconnect-stream': 'a'.repeat(32),
  'disconnect-stream-reopened': 'c'.repeat(32),
}

function streamLogs() {
  const markers = name => ['stream started', 'signal aborted', 'stream cancelled'].map(message => ({
    function: 'disconnect-stream', callId: streamIds[name], level: 'info', message,
  }))
  return [
    ...markers('disconnect-stream'),
    ...markers('disconnect-stream-reopened'),
    {
      function: 'late-product-stream', callId: streamIds['late-product-stream'], level: 'error',
      message: 'Declare limits.stream.productCalls: true to call a product for the whole stream.',
    },
  ]
}

const lines = entries => entries.map(entry => JSON.stringify(entry)).join('\n')

test('stream logs allow either callback order on both disconnects and ignore other calls and host output', () => {
  const [start, abort, cancel, reopen, secondAbort, secondCancel, error] = streamLogs()
  for (const first of [[abort, cancel], [cancel, abort]]) {
    for (const second of [[secondAbort, secondCancel], [secondCancel, secondAbort]]) {
      const output = lines([
        { ...error, callId }, error, start, { ...start, callId }, ...first,
        { function: 'disconnect-stream', caller: 'page', status: 200 }, reopen, ...second,
      ])
      assert.ok(functionStreamLogsMatch(streamIds, 'The reference host could not stop a function answer.\n' + output))
    }
  }
})

test('each disconnect marker and the refusal must occur exactly once for the matching call', () => {
  const entries = streamLogs()
  for (const [index, entry] of entries.entries()) {
    for (const replacement of [
      [], [entry, entry], [{ ...entry, callId }], [{ ...entry, function: 'other' }],
      [{ ...entry, level: 'warn' }], [{ ...entry, message: 'synthetic response data' }],
    ]) {
      assert.equal(functionStreamLogsMatch(streamIds, lines(entries.toSpliced(index, 1, ...replacement))), false)
    }
  }
})

test('both callbacks must follow their own start and precede the next start', () => {
  const [start, abort, cancel, reopen, secondAbort, secondCancel, error] = streamLogs()
  for (const events of [
    [abort, start, cancel, reopen, secondAbort, secondCancel],
    [start, abort, reopen, cancel, secondAbort, secondCancel],
    [start, cancel, reopen, abort, secondAbort, secondCancel],
    [start, abort, cancel, secondCancel, reopen, secondAbort],
  ]) {
    assert.equal(functionStreamLogsMatch(streamIds, lines([...events, error])), false)
  }
})

test('only the opted-out call may log an error and it must name the productCalls setting', () => {
  const entries = streamLogs()
  const error = entries.at(-1)
  const other = { ...error, message: 'limits.stream.productCallsExtra' }
  const optedIn = { ...error, function: 'late-product-stream-opt-in', callId: streamIds['late-product-stream-opt-in'] }
  for (const invalid of [
    [...entries.slice(0, -1), other], [...entries, other], [...entries, optedIn],
    [...entries, { ...optedIn, message: 'synthetic response data' }],
  ]) {
    assert.equal(functionStreamLogsMatch(streamIds, lines(invalid)), false)
  }
  const output = lines(entries)
  for (const id of [undefined, error.callId]) {
    assert.equal(functionStreamLogsMatch({ ...streamIds, 'late-product-stream-opt-in': id }, output), false)
  }
  assert.equal(functionStreamLogsMatch(streamIds, output + '\n{"message":synthetic data}'), false)
})

function certificate(t) {
  const config = mkdtempSync(join(tmpdir(), 'reference-streams-'))
  t.after(() => rmSync(config, { recursive: true, force: true }))
  mkdirSync(join(config, 'trust'))
  const key = join(config, 'server.key')
  const cert = join(config, 'trust/https-ca.pem')
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', '/CN=Synthetic Stream Test', '-addext', 'subjectAltName=IP:' + new URL(origin).hostname,
    '-keyout', key, '-out', cert,
  ], { stdio: 'pipe' })
  return { config, key: readFileSync(key), cert: readFileSync(cert) }
}

async function gateway(t, handle) {
  const { config, key, cert } = certificate(t)
  const server = createServer({ key, cert }, handle)
  t.after(async () => {
    const closed = once(server, 'close')
    server.close()
    server.closeAllConnections()
    await closed
  })
  server.listen(0, new URL(origin).hostname)
  await once(server, 'listening')
  return { config, appPort: server.address().port, cookieHeader }
}

function afterDelay(response, ms, send) {
  // Keep the gateway on real time when the test advances the caller's watchdog.
  const timer = schedule(send, ms)
  response.once('close', () => cancel(timer))
}

function productAnswer(response, suffix) {
  response.write('sta')
  response.write('rted')
  afterDelay(response, 1_100, () => response.write(suffix.slice(0, -1)))
  afterDelay(response, 1_150, () => response.end(suffix.slice(-1)))
}

function busy(response, code = 'function.not-started') {
  response.writeHead(503, { 'content-type': 'application/problem+json', 'retry-after': '1' })
  response.end(JSON.stringify({
    status: 503, code, traceId: response.getHeader('registry-call-id'), outcomeUnknown: false,
  }))
}

async function streamGateway(t, overrides = {}) {
  const block = codings => deterministicEncodedPayload({ size: 65_536, seed: 0x3002, codings })
  const blocks = [await block('identity'), await block('gzip')]
  const paths = [download, download, events, ...[
    'late-product-stream', 'late-product-stream-opt-in',
    'silent-stream', 'idle-stream', 'total-stream', 'endless-answer',
  ].map(name => '/api/functions/' + name), disconnect, disconnect, disconnect]
  const calls = []
  const options = await gateway(t, (request, response) => {
    const index = calls.length
    const { headers, url } = request
    let body = ''
    request.on('data', chunk => { body += chunk })
    request.on('end', () => {
      calls.push(request.method === 'POST' && body === '{}' && url === paths[index]
        && headers.host === new URL(origin).host && headers.origin === origin
        && headers['registry-client'] === 'page' && headers['content-type'] === 'application/json'
        && headers.cookie === (index < 2 ? 'synthetic=download' : 'synthetic=events')
        && headers['accept-encoding'] === (index === 1 ? 'gzip' : 'identity'))
      response.setHeader('registry-call-id', (index + 1).toString(16).repeat(32))
      const name = url.split('/').at(-1)
      if (overrides[name]) {
        overrides[name](response)
      } else if (url === disconnect) {
        if (index === 10) busy(response)
        else response.write('started')
      } else if (index < 2) {
        const bytes = blocks[index]
        response.setHeader('content-length', 1024 * bytes.length)
        if (index === 1) response.setHeader('content-encoding', 'gzip')
        Readable.from(Array(1024).fill(bytes)).pipe(response)
      } else if (url === events) {
        response.setHeader('content-type', 'text/event-stream')
        for (let i = 1; i <= 20; i++) response.write(`data: ${i} ${Date.now()}\n\n`)
        response.end()
      } else if (name === 'late-product-stream') {
        productAnswer(response, '403 session.call-ended')
      } else if (name === 'late-product-stream-opt-in') {
        productAnswer(response, 'count: 0')
      } else if (name === 'silent-stream') {
        afterDelay(response, 1_000, () => {
          response.writeHead(504, { 'content-type': 'application/problem+json' })
          response.end(JSON.stringify({ status: 504, code: 'function.timeout' }))
        })
      } else {
        response.setHeader('content-type', 'text/plain')
        response.write('sta')
        response.write('rted')
        afterDelay(response, name === 'endless-answer' ? 1_000 : 2_000, () => response.destroy())
      }
    })
  })
  return { options, calls }
}

test('the registrar receives both downloads, events, late product results, four clock outcomes and a slot after disconnect over the published port', async t => {
  const { options, calls } = await streamGateway(t, {
    'late-product-stream-opt-in': response => productAnswer(response, 'count: 42'),
  })
  const result = await proveFunctionStreams(options)
  assert.deepEqual(calls, Array(12).fill(true))
  assert.ok(functionStreamLogsMatch(result, lines(streamLogs())))
  assert.ok(isDeepStrictEqual(result, {
    'large-download-identity': '1'.repeat(32),
    'large-download-gzip': '2'.repeat(32),
    'sse-answer': '3'.repeat(32),
    'late-product-stream': '4'.repeat(32),
    'late-product-stream-opt-in': '5'.repeat(32),
    'silent-stream': '6'.repeat(32),
    'idle-stream': '7'.repeat(32),
    'total-stream': '8'.repeat(32),
    'endless-answer': '9'.repeat(32),
    'disconnect-stream': 'a'.repeat(32),
    'disconnect-stream-reopened': 'c'.repeat(32),
  }))
})

function start(response) {
  response.write('sta')
  response.write('rted')
}

async function disconnectGateway(t, sends) {
  const closed = []
  const calls = []
  const options = await gateway(t, (request, response) => {
    const index = closed.length
    closed.push(once(response, 'close'))
    calls.push(request.url === disconnect && request.headers.cookie === 'synthetic=registrar' && index < sends.length)
    response.setHeader('registry-call-id', String(index + 1).repeat(32))
    request.resume()
    if (sends[index]) sends[index](response)
    else response.end()
  })
  t.after(() => assert.ok(calls.every(Boolean)))
  let cookies = 0
  options.cookieHeader = async path => path === disconnect && ++cookies === 1 ? 'synthetic=registrar' : ''
  return { options, closed }
}

test('disconnect closes both open streams and retries a busy slot with the same caller', async t => {
  const sequence = []
  function stream(response) {
    response.once('close', () => sequence.push(response.writableEnded ? 'ended' : 'aborted'))
    start(response)
  }
  const { options, closed } = await disconnectGateway(t, [
    stream, response => {
      sequence.push('busy')
      busy(response)
    }, busy, response => {
      sequence.push('reopened')
      stream(response)
    },
  ])
  const result = await proveDisconnect(options)
  await Promise.all(closed)
  assert.deepEqual(sequence, ['busy', 'aborted', 'reopened', 'aborted'])
  assert.ok(isDeepStrictEqual(result, {
    'disconnect-stream': '1'.repeat(32), 'disconnect-stream-reopened': '4'.repeat(32),
  }))
})

for (const [outcome, sends, failure = 'invalid streamed answer'] of [
  ['wrong first bytes', [response => response.write('synthetic')]],
  ['clean end', [response => response.end('started'), busy]],
  ['early cut', [response => {
    start(response)
    afterDelay(response, 30, () => response.destroy())
  }, response => afterDelay(response, 80, () => busy(response))]],
  ['extra bytes', [response => {
    start(response)
    afterDelay(response, 30, () => response.write('synthetic'))
  }, response => afterDelay(response, 80, () => busy(response))]],
  ['second admission', [start, start]],
  ['different problem', [start, response => busy(response, 'session.busy')]],
  ['missing refusal ID', [start, response => {
    response.removeHeader('registry-call-id')
    busy(response)
  }]],
  ['unbounded refusal', [start, response => {
    response.writeHead(503, { 'content-type': 'application/problem+json', 'retry-after': '1' })
    response.write(' '.repeat(65_536))
  }]],
  ['unrelated 503 on retry', [start, busy, response => busy(response, 'function.busy')]],
  ['wrong reopened bytes', [start, busy, response => response.write('synthetic')]],
  ['reopened stream already ended', [start, busy, response => response.end('started')]],
  ['missing reopened ID', [start, busy, response => {
    response.removeHeader('registry-call-id')
    start(response)
  }], 'invalid call ID'],
  ['reused call ID', [start, busy, response => {
    response.setHeader('registry-call-id', '1'.repeat(32))
    start(response)
  }]],
  ['retry finishing outside the original two seconds', [start, busy, busy, response => {
    response.write('sta')
    afterDelay(response, 1_200, () => response.write('rted'))
  }], 'caller timed out'],
]) {
  test(`disconnect rejects ${outcome} without disclosing response data`, async t => {
    const { options, closed } = await disconnectGateway(t, sends)
    await assert.rejects(proveDisconnect(options), { message: 'disconnect-stream: ' + failure })
    await Promise.all(closed)
  })
}

for (const [outcome, name, send] of [
  ['success without opt-in', 'late-product-stream', response => productAnswer(response, 'count: 1')],
  ['wrong refusal', 'late-product-stream', response => productAnswer(response, '403 synthetic.problem')],
  ['refusal with opt-in', 'late-product-stream-opt-in', response => productAnswer(response, '403 session.call-ended')],
  ['negative count', 'late-product-stream-opt-in', response => productAnswer(response, 'count: -1')],
  ['fractional count', 'late-product-stream-opt-in', response => productAnswer(response, 'count: 1.5')],
  ['extra bytes', 'late-product-stream-opt-in', response => productAnswer(response, 'count: 1\n')],
  ['oversized count', 'late-product-stream-opt-in', response => productAnswer(response, 'count: ' + '1'.repeat(1024))],
  ['late start', 'late-product-stream', response => {
    afterDelay(response, 1_100, () => productAnswer(response, '403 session.call-ended'))
  }],
  ['early suffix', 'late-product-stream', response => {
    response.write('started')
    afterDelay(response, 100, () => response.write('403 '))
    afterDelay(response, 1_100, () => response.end('session.call-ended'))
  }],
  ['late suffix', 'late-product-stream', response => {
    response.write('started')
    afterDelay(response, 5_100, () => response.end('403 session.call-ended'))
  }],
  ['truncated transport', 'late-product-stream-opt-in', response => {
    response.write('started')
    afterDelay(response, 1_100, () => response.write('count: 1'))
    afterDelay(response, 1_200, () => response.destroy())
  }],
]) {
  test(`a late product call with ${outcome} fails without disclosing bytes`, async t => {
    const { options } = await streamGateway(t, { [name]: send })
    await assert.rejects(proveFunctionStreams(options), { message: name + ': invalid streamed answer' })
  })
}

test('a different 504 problem fails without disclosing the body', async t => {
  const { options } = await streamGateway(t, {
    'silent-stream': response => afterDelay(response, 1_000, () => {
      response.writeHead(504, { 'content-type': 'application/problem+json' })
      response.end(JSON.stringify({ status: 504, code: 'synthetic.problem' }))
    }),
  })
  await assert.rejects(proveFunctionStreams(options), { message: 'silent-stream: invalid streamed answer' })
})

for (const [outcome, finish] of [
  ['clean end', response => afterDelay(response, 2_000, () => response.end())],
  ['early cut', response => afterDelay(response, 100, () => response.destroy())],
  ['late cut', response => afterDelay(response, 4_000, () => response.destroy())],
  ['extra bytes', response => {
    response.write('synthetic body')
    afterDelay(response, 2_000, () => response.destroy())
  }],
  ['invalid chunk framing', response => afterDelay(response, 2_000, () => response.socket.write('invalid\r\n'))],
]) {
  test(`an idle stream with ${outcome} fails without disclosing bytes`, async t => {
    const { options } = await streamGateway(t, {
      'idle-stream': response => {
        response.write('started')
        finish(response)
      },
    })
    await assert.rejects(proveFunctionStreams(options), { message: 'idle-stream: invalid streamed answer' })
  })
}

test('the caller watchdog cannot stand in for the host cutting the stream', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const { options } = await streamGateway(t, {
    'idle-stream': response => {
      response.write('started')
      afterDelay(response, 2_000, () => t.mock.timers.tick(6_000))
    },
  })
  await assert.rejects(proveFunctionStreams(options), { message: 'idle-stream: caller timed out' })
})

test('the configured CA must trust the gateway', async t => {
  const options = await gateway(t, (_, response) => response.end())
  await assert.rejects(proveFunctionStreams({ ...options, config: certificate(t).config }), /HTTPS request failed/u)
})

test('a redirect fails without making a second request', async t => {
  let calls = 0
  const options = await gateway(t, (_, response) => {
    calls++
    response.writeHead(307, { location: '/elsewhere', 'registry-call-id': callId })
    response.end()
  })
  await assert.rejects(proveFunctionStreams(options), /HTTP 307/u)
  assert.equal(calls, 1)
})

for (const id of [callId.toUpperCase(), callId.slice(1), callId + '0']) {
  test(`rejects a malformed call ID of length ${id.length} without disclosing it`, async t => {
    const options = await gateway(t, (_, response) => {
      response.writeHead(200, { 'registry-call-id': id })
      response.end()
    })
    await assert.rejects(proveFunctionStreams(options), { message: 'large-download-identity: invalid call ID' })
  })
}

test('failed download checks do not expose header values or body bytes', async t => {
  const options = await gateway(t, (_, response) => {
    response.writeHead(200, {
      'registry-call-id': callId, 'content-length': 64 * 1024 * 1024, 'content-encoding': 'synthetic',
    })
    response.write('synthetic body')
  })
  await assert.rejects(proveFunctionStreams(options), { message: 'large-download-identity: invalid streamed answer' })
})

test('a short answer from the host fails separately from a caller timeout', async t => {
  const options = await gateway(t, (_, response) => {
    response.writeHead(200, { 'registry-call-id': callId, 'content-length': 64 * 1024 * 1024 })
    response.end(deterministicBytes(1, 0x3002))
  })
  await assert.rejects(proveFunctionStreams(options), { message: 'large-download-identity: invalid streamed answer' })
})

for (const stall of ['before headers', 'during the body']) {
  test(`the absolute caller deadline closes a request stalled ${stall}`, { timeout: 60_000 }, async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const started = Promise.withResolvers()
    const options = await gateway(t, (_, response) => {
      t.mock.timers.tick(10_000)
      if (stall === 'during the body') {
        response.writeHead(200, { 'registry-call-id': callId, 'content-length': 64 * 1024 * 1024 })
        response.write(deterministicBytes(1, 0x3002))
      }
      started.resolve({ closed: once(response, 'close') })
    })
    const failure = assert.rejects(proveFunctionStreams(options), /caller timed out/u)
    const { closed } = await started.promise
    await pause(30)
    t.mock.timers.tick(5_000)
    await failure
    await closed
  })
}
