import assert from 'node:assert/strict'
import { json as readJson } from 'node:stream/consumers'
import { assertRawBytesEqual } from './raw-http.mjs'
import { deterministicEncodedPayload } from './service-bundle.mjs'

// A write can span multiple HTTP reads. Wait for all its bytes before letting the
// function write again, close or fail.
export async function assertNextBytes(chunks, expected) {
  const received = []
  let length = 0
  while (length < expected.length) {
    const { done, value } = await chunks.next()
    assert.equal(done, false, 'the answer ended before the write arrived')
    received.push(value)
    length += value.length
  }
  assertRawBytesEqual(Buffer.concat(received), expected, 'streamed write')
}

export async function assertCut(answer, chunks) {
  await assert.rejects(chunks.next(), { code: 'ECONNRESET' })
  assert.equal(answer.complete, false)
}

export async function assertClockAnswer(answer, chunks, started, expectedMs) {
  if (answer.statusCode === 504) {
    assert.equal(answer.headers['content-type'], 'application/problem+json')
    const problem = await readJson(chunks)
    assert.equal(problem.code, 'function.timeout')
    assert.equal(problem.status, 504)
    assert.equal(answer.complete, true)
  } else {
    await assertNextBytes(chunks, Buffer.from('started'))
    await assertCut(answer, chunks)
  }
  // Allow transport overhead but exclude the gateway's two-second backstop.
  const elapsed = performance.now() - started
  assert.ok(elapsed >= expectedMs - 50 && elapsed < expectedMs + 1_000)
}

export async function assertLargeDownload(answer, chunks, encoding) {
  const size = 64 * 1024 * 1024
  const blockSize = 65_536
  const expected = await deterministicEncodedPayload({ size: blockSize, seed: 0x3002, codings: encoding })
  const length = size / blockSize * expected.length
  assert.equal(answer.headers['content-length'], String(length))
  assert.equal(answer.headers['content-encoding'], encoding === 'gzip' ? 'gzip' : undefined)
  let received = 0
  for await (const chunk of chunks) {
    let start = 0
    while (start < chunk.length) {
      const offset = received % expected.length
      const count = Math.min(chunk.length - start, expected.length - offset)
      assert.ok(chunk.subarray(start, start + count).equals(expected.subarray(offset, offset + count)),
        `download differs in the range starting at byte ${received}`)
      received += count
      start += count
    }
  }
  assert.equal(received, length)
  assert.equal(answer.complete, true)
}

export async function assertSseAnswer(answer, chunks) {
  assert.ok(answer.headers['content-type'] === 'text/event-stream')
  // An HTTP read can split an event or include several. Time each complete event at the caller.
  let pending = ''
  let count = 0
  for await (const chunk of chunks) {
    const received = Date.now()
    const events = (pending + chunk.toString('utf8')).split('\n\n')
    pending = events.pop()
    for (const event of events) {
      const match = /^data: (\d+) (\d+)$/u.exec(event)
      assert.ok(match, 'expected a numbered event with its write time')
      count++
      assert.equal(Number(match[1]), count)
      const elapsed = received - Number(match[2])
      assert.ok(elapsed >= 0 && elapsed < 1_000, `event ${count} arrived after ${elapsed} ms`)
    }
  }
  assert.equal(pending.length, 0)
  assert.equal(count, 20)
  assert.equal(answer.complete, true)
}
