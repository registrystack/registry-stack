import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { closeSync, openSync, readFileSync, statfsSync, unlinkSync, writeSync } from 'node:fs'
import { request as httpsRequest } from 'node:https'
import { join } from 'node:path'
import { setTimeout as pause } from 'node:timers/promises'
import { json, origin } from './reference-browser.mjs'

function records(folder) {
  const file = readFileSync(join(folder, 'audit.jsonl'), 'utf8')
  // Exhaustion can leave a partial final write. Session recovers that tail
  // when it reopens the journal. The proof counts complete records only.
  const end = file.lastIndexOf('\n')
  if (end < 0) return []
  return file.slice(0, end).split('\n').map(line => {
    try {
      return JSON.parse(line).record
    } catch {
      throw new Error('The journal has a malformed complete entry.')
    }
  })
}

export async function eventually(check, detail, milliseconds = 5000) {
  const deadline = Date.now() + milliseconds
  do {
    const result = await check()
    if (result) return result
    await pause(100)
  } while (Date.now() < deadline)
  assert.fail(detail)
}

function assertProblem(response, status, code, outcomeUnknown) {
  assert.equal(response.status, status, code)
  assert.equal(response.headers['content-type'], 'application/problem+json', code)
  const problem = json(response)
  assert.equal(problem.code, code)
  if (outcomeUnknown !== undefined) assert.equal(problem.outcomeUnknown, outcomeUnknown, code)
}

export async function proveFunctionTimeouts({ appPort, config, browser, route, timeoutSeconds }) {
  const budget = timeoutSeconds * 1000
  assert.equal(budget, 22_000, 'The timeout fixture must exceed the proxy default.')
  const ca = readFileSync(join(config, 'trust/https-ca.pem'))
  const timed = suffix => new Promise((resolve, reject) => {
    const started = performance.now()
    const request = httpsRequest({
      hostname: '127.0.0.1', port: appPort, ca, method: 'POST', path: route + '/__reference-timeout/' + suffix,
      headers: { Host: new URL(origin).host, Origin: origin, 'Registry-Client': 'page', Cookie: browser.cookieHeader() },
      timeout: budget + 6000,
    }, response => {
      const chunks = []
      response.on('data', chunk => chunks.push(chunk))
      response.on('error', reject)
      response.on('end', () => resolve({
        status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks),
        elapsed: Math.round(performance.now() - started),
      }))
    })
    request.on('timeout', () => request.destroy(new Error('The timed gateway probe received no timely answer.')))
    request.on('error', reject)
    request.end()
  })

  const [near, late] = await Promise.all([timed('near'), timed('late')])
  assert.equal(near.status, 200, 'The generated gateway must allow an answer near the function deadline.')
  assert.deepEqual(json(near), { answered: 'near' })
  assert.ok(near.elapsed >= budget - 2600 && near.elapsed < budget, 'The successful answer must use most of the budget.')
  assertProblem(late, 504, 'function.timeout', false)
  assert.match(late.headers['registry-call-id'], /^[0-9a-f]{32}$/u)
  assert.equal(json(late).traceId, late.headers['registry-call-id'])
  assert.ok(late.elapsed >= budget - 600 && late.elapsed < budget + 2000, 'The timeout response must arrive at the function deadline.')
  return { budgetMs: budget, answeredAfterMs: near.elapsed, timedOutAfterMs: late.elapsed }
}

// The caller cannot assume a timeout means no write. Confirm the original
// effect and the audit trail before resubmitting the same registration.
export async function proveCommittedTimeout({ register, read, correlate, interrupt, recover }) {
  const before = await read()
  const calls = new Set()
  const joinCall = async response => {
    const id = response.headers['registry-call-id']
    assert.match(id, /^[0-9a-f]{32}$/u)
    assert.ok(!calls.has(id), 'Each submission must have a distinct call ID.')
    calls.add(id)
    await correlate(id)
  }
  const newRecord = ids => {
    const added = ids.filter(id => !before.includes(id))
    assert.equal(added.length, 1, 'The interrupted registration must leave one new Record.')
    assert.deepEqual(ids, [...before, added[0]].sort())
    return added[0]
  }
  // The disposable handler holds its first successful reply after each
  // process start. Observe the write independently before interrupting it.
  let original
  if (interrupt) {
    const pending = register().catch(error => error)
    const visible = await eventually(async () => {
      const ids = await read()
      return ids.length > before.length && ids
    }, 'The registration did not commit before the interruption.')
    original = newRecord(visible)
    interrupt()
    const interrupted = await pending
    if (interrupted instanceof Error) throw interrupted
    assertProblem(interrupted, 502, 'function.upstream-failed', true)
    await joinCall(interrupted)
    assert.deepEqual(await read(), visible, 'The same Record must survive the crash.')
    await recover()
    assert.deepEqual(await read(), visible, 'The same Record must survive the restart.')
  }
  const lost = await register()
  assertProblem(lost, 504, 'function.timeout', true)
  assert.equal(json(lost).traceId, lost.headers['registry-call-id'])
  await joinCall(lost)
  const committed = await read()
  const id = newRecord(committed)
  if (interrupt) assert.equal(id, original, 'The same Record must survive the timeout.')
  const replay = await register()
  assert.equal(replay.status, 200)
  assert.equal(json(replay).recordId, id, 'Retrying the attempt must return the same Record.')
  await joinCall(replay)
  assert.deepEqual(await read(), committed, 'A retry must not create a duplicate Record.')
  const proof = { status: lost.status, outcomeUnknown: true, committed: 1, replayed: true }
  if (interrupt) proof.interruption = { status: 502, outcomeUnknown: true, calls: calls.size }
  return proof
}

export async function proveHostFailure({ browser, route, compose, journal }) {
  const registration = () => browser.app(route, {
    method: 'POST', headers: { 'Idempotency-Key': randomUUID() },
    body: { legalName: 'Synthetic host interruption proof', registrationNumber: 'HOST-' + randomUUID().slice(0, 8) },
  })
  const start = async () => {
    compose('start', 'application')
    await eventually(async () => (await browser.app(route)).status === 405, 'The restarted function host did not answer.')
  }

  compose('stop', 'application')
  try {
    const stopped = await registration()
    assertProblem(stopped, 503, 'function.not-started', false)
    assert.equal(stopped.headers['retry-after'], '1')
  } finally {
    await start()
  }

  const before = records(journal).length
  compose('pause', 'breg')
  try {
    const flight = registration().catch(error => error)
    await eventually(() => records(journal).slice(before)
      .some(record => record.action === 'function-swap' && record.outcome === 'ok'),
    'The interrupted call did not start its product request.')
    compose('kill', '-s', 'SIGKILL', 'application')
    const interrupted = await flight
    if (interrupted instanceof Error) throw interrupted
    assertProblem(interrupted, 502, 'function.upstream-failed', true)
  } finally {
    compose('unpause', 'breg')
    await start()
  }
  return { stopped: '503 function.not-started', interrupted: '502 function.upstream-failed' }
}

function fill(journal, padding) {
  assert.equal(statfsSync(journal).type, 0x01021994, 'The proof must fill only its own tmpfs.')
  const fd = openSync(padding, 'wx', 0o600)
  const bytes = Buffer.alloc(4096)
  try {
    while (true) writeSync(fd, bytes)
  } catch (error) {
    if (error.code !== 'ENOSPC') throw error
  } finally {
    closeSync(fd)
  }
  assert.equal(statfsSync(journal).bavail, 0, 'The temporary journal filesystem must be full.')
}

export async function proveJournalRecovery({ admit, swap, journal, sessionStart }) {
  assert.equal((await admit()).status, 202, 'The probe needs a live pass before filling the journal.')
  const before = sessionStart()
  const padding = join(journal, 'fault-probe-padding')
  let faultAt
  try {
    fill(journal, padding)
    // An existing journal block can still have room for a final append. Once
    // the writer tries to allocate a new block, the audited read must stop.
    await eventually(async () => {
      const answer = await swap()
      assert.ok(['200', '503 session.unavailable'].includes(answer), 'Unexpected reply during journal exhaustion.')
      return answer === '503 session.unavailable'
    }, 'A full journal must refuse product swaps.')
    assertProblem(await admit(), 503, 'session.unavailable')
    faultAt = records(journal).length
  } finally {
    unlinkSync(padding)
  }

  await eventually(async () => (await admit()).status === 202, 'Admissions did not recover after freeing the journal.')
  assert.equal(await swap(), '200', 'Product swaps must recover after freeing the journal.')
  assert.equal(sessionStart(), before, 'Session must recover without a restart.')
  const resumed = records(journal).slice(faultAt)
  assert.equal(resumed[0]?.action, 'journal-resumed')
  assert.ok(resumed.some(record => record.action === 'journal-resumed' && record.outcome === 'ok'
    && Number.isFinite(Date.parse(record.faultBegan))), 'The journal must close and timestamp the gap.')
  return { admissionWhileFull: 503, swapWhileFull: 503, resumed: true, sameSessionProcess: true }
}
