import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { request as httpsRequest } from 'node:https'
import { join } from 'node:path'
import { setTimeout as pause } from 'node:timers/promises'
import { origin } from './reference-browser.mjs'
import { assertClockAnswer, assertLargeDownload, assertNextBytes, assertSseAnswer } from './stream-answers.mjs'

async function assertLateProductAnswer(answer, chunks, started, productCalls) {
  await assertNextBytes(chunks, Buffer.from('started'))
  assert.ok(performance.now() - started < 1_000)

  // The refusal is longer than any count from page.items.length.
  const refusal = '403 session.call-ended'
  let suffix = ''
  for await (const chunk of chunks) {
    assert.ok(performance.now() - started > 1_000)
    assert.ok(suffix.length + chunk.length <= refusal.length)
    suffix += chunk.toString('latin1')
  }
  assert.ok(performance.now() - started < 5_000)
  assert.equal(answer.complete, true)
  if (productCalls) assert.match(suffix, /^count: \d+$/u)
  else assert.equal(suffix, refusal)
}

// Use the raw HTTPS response so the download check sees each gzip member on the wire.
function streamCaller({ appPort, config, cookieHeader }) {
  const ca = readFileSync(join(config, 'trust/https-ca.pem'))
  const target = new URL(origin)

  return async function prove(name, encoding, timeoutMs, check, expectedStatuses = [200]) {
    const path = '/api/functions/' + name
    const caseId = name === 'large-download' ? name + '-' + encoding : name
    let request, closed, watchdog
    let timedOut = false
    let failure = 'HTTPS request failed'
    try {
      request = httpsRequest({
        hostname: target.hostname, port: appPort, ca, method: 'POST', path, agent: false,
        headers: {
          Host: target.host, Origin: origin, 'Registry-Client': 'page', Cookie: await cookieHeader(path),
          'Content-Type': 'application/json', 'Accept-Encoding': encoding,
        },
      })
      closed = new Promise(resolve => request.once('close', resolve))
      watchdog = setTimeout(() => {
        timedOut = true
        request.destroy()
      }, timeoutMs)
      const started = performance.now()
      let requestFailed = false
      const answer = await new Promise((resolve, reject) => {
        request.once('response', resolve)
        request.once('error', error => {
          // After headers, even a parser failure can look like ECONNRESET on the body.
          requestFailed = error.code !== 'ECONNRESET'
          reject(error)
        })
        request.end('{}')
      })
      failure = 'HTTP ' + answer.statusCode
      assert.ok(expectedStatuses.includes(answer.statusCode))
      const callId = answer.headers['registry-call-id']
      failure = 'invalid call ID'
      assert.ok(/^[0-9a-f]{32}$/u.test(callId))
      failure = 'invalid streamed answer'
      await check(answer, answer.iterator(), started)
      assert.equal(requestFailed, false)
      assert.equal(timedOut, false)
      return callId
    } catch {
      // Transport errors and assertion diffs can carry headers or response data.
      throw new Error(caseId + ': ' + (timedOut ? 'caller timed out' : failure))
    } finally {
      clearTimeout(watchdog)
      request?.destroy()
      await closed
    }
  }
}

async function assertBusy(answer, chunks) {
  assert.equal(answer.headers['content-type'], 'application/problem+json')
  assert.equal(answer.headers['retry-after'], '1')
  let body = ''
  for await (const chunk of chunks) {
    assert.ok(body.length + chunk.length <= 4_096)
    body += chunk.toString('latin1')
  }
  assert.equal(answer.complete, true)
  const problem = JSON.parse(body)
  assert.equal(problem.status, 503)
  assert.equal(problem.code, 'function.not-started')
  assert.equal(problem.outcomeUnknown, false)
  assert.equal(problem.traceId, answer.headers['registry-call-id'])
}

function assertOpen(answer) {
  assert.equal(answer.complete, false)
  assert.equal(answer.destroyed, false)
  assert.equal(answer.readableLength, 0)
}

export async function proveDisconnect(options) {
  const name = 'disconnect-stream'
  let cookie
  const prove = streamCaller({ ...options, cookieHeader: path => cookie ??= options.cookieHeader(path) })
  let deadline
  const first = await prove(name, 'identity', 5_000, async (answer, chunks) => {
    await assertNextBytes(chunks, Buffer.from('started'))
    await prove(name, 'identity', 2_000, assertBusy, [503])
    assertOpen(answer)
    // Returning destroys the first request. Include its close in the two seconds.
    deadline = performance.now() + 2_000
  })

  // The host may still be releasing the slot. Honour Retry-After within the same deadline.
  while (performance.now() < deadline) {
    let busy = false
    const next = await prove(name, 'identity', deadline - performance.now(), async (answer, chunks) => {
      if (answer.statusCode === 503) {
        await assertBusy(answer, chunks)
        busy = true
        return
      }
      await assertNextBytes(chunks, Buffer.from('started'))
      assertOpen(answer)
      assert.notEqual(answer.headers['registry-call-id'], first)
      assert.ok(performance.now() < deadline)
    }, [200, 503])
    if (!busy) return { [name]: first, 'disconnect-stream-reopened': next }
    if (performance.now() + 1_000 >= deadline) break
    await pause(1_000)
  }
  throw new Error(name + ': caller timed out')
}

export async function proveFunctionStreams(options) {
  const prove = streamCaller(options)
  const download = encoding => prove('large-download', encoding, 15_000,
    (answer, chunks) => assertLargeDownload(answer, chunks, encoding))
  const lateProduct = (name, productCalls) => prove(name, 'identity', 6_000,
    (answer, chunks, started) => assertLateProductAnswer(answer, chunks, started, productCalls))
  const clock = (name, expectedMs, status = 200) => prove(name, 'identity', 6_000,
    (answer, chunks, started) => assertClockAnswer(answer, chunks, started, expectedMs), [status])

  return {
    'large-download-identity': await download('identity'),
    'large-download-gzip': await download('gzip'),
    'sse-answer': await prove('sse-answer', 'identity', 25_000, assertSseAnswer),
    'late-product-stream': await lateProduct('late-product-stream', false),
    'late-product-stream-opt-in': await lateProduct('late-product-stream-opt-in', true),
    'silent-stream': await clock('silent-stream', 1_000, 504),
    'idle-stream': await clock('idle-stream', 2_000),
    'total-stream': await clock('total-stream', 2_000),
    'endless-answer': await clock('endless-answer', 1_000),
    ...await proveDisconnect(options),
  }
}

// Check one unprefixed snapshot. Host outcomes and warnings can be interleaved
// with the function logs, and the last disconnect may still be reaching the log.
export function functionStreamLogsMatch(calls, output) {
  const first = calls['disconnect-stream']
  const reopened = calls['disconnect-stream-reopened']
  const refused = calls['late-product-stream']
  const allowed = calls['late-product-stream-opt-in']
  const ids = new Set([first, reopened, refused, allowed])
  if (ids.size !== 4 || ids.has(undefined)) return false

  const before = []
  const after = []
  let refusal = false
  for (const line of output.split('\n')) {
    if (!line.startsWith('{')) continue
    let entry
    try {
      entry = JSON.parse(line)
    } catch {
      // A parser error can contain the log line.
      return false
    }
    const { callId, level, message } = entry
    if (!ids.has(callId)) continue
    if (callId === refused || callId === allowed) {
      if (level !== 'error') continue
      if (callId !== refused || refusal || entry.function !== 'late-product-stream'
        || typeof message !== 'string' || !/\blimits\.stream\.productCalls\b/u.test(message)) return false
      refusal = true
    } else {
      if (entry.function !== 'disconnect-stream' || level !== 'info') return false
      if (callId === first && after.length) return false
      const events = callId === first ? before : after
      events.push(message)
    }
  }
  const disconnected = events => events.length === 3 && events[0] === 'stream started'
    && events.includes('signal aborted') && events.includes('stream cancelled')
  return refusal && disconnected(before) && disconnected(after)
}
