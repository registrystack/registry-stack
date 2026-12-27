// The door probe reports each position and door answer as the network proof reads it, so a
// probe that cannot tell a refusal from a connection, or that sends a request the door
// should refuse in another shape, cannot pass the proof by mistake.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as pause } from 'node:timers/promises'
import { test } from 'node:test'
import { addressOptions, answer, cookieLines, doorChecks, reach, reviewChecks } from './door-probe.mjs'
import { callSwaps, traceJoin } from './trace-join.mjs'
import { proveCommittedTimeout, proveHostFailure, servedAnswer } from './live-function-faults.mjs'

test('reconcile a committed registration before retrying a lost reply', async () => {
  const first = 'a'.repeat(32)
  const second = 'b'.repeat(32)
  const fixture = (change = {}) => {
    const entries = [['old'], ['new', 'old'], ['new', 'old']]
    const responses = [
      { status: 504, headers: { 'content-type': 'application/problem+json', 'registry-call-id': first },
        body: Buffer.from(JSON.stringify({ code: 'function.timeout', traceId: first, outcomeUnknown: true })) },
      { status: 200, headers: { 'registry-call-id': second }, body: Buffer.from('{"recordId":"new"}') },
    ]
    if (change.doubled) entries[2].push('duplicate')
    if (change.missing) entries[1] = ['old']
    if (change.wrong) responses[1].body = Buffer.from('{"recordId":"other"}')
    if (change.known) responses[0].body = Buffer.from('{"code":"function.timeout","outcomeUnknown":false}')
    const steps = []
    const proof = proveCommittedTimeout({
      register: async () => { steps.push('submit'); return responses.shift() },
      read: async () => { steps.push('read'); return entries.shift() },
      correlate: async id => { steps.push(id) },
    })
    return { steps, proof }
  }
  const { proof, steps } = fixture()
  assert.deepEqual(await proof, { status: 504, outcomeUnknown: true, committed: 1, replayed: true })
  assert.deepEqual(steps, ['read', 'submit', first, 'read', 'submit', second, 'read'])
  const missing = fixture({ missing: true })
  await assert.rejects(missing.proof, /one new Record/)
  assert.equal(missing.steps.filter(step => step === 'submit').length, 1)
  await assert.rejects(fixture({ doubled: true }).proof, /duplicate/)
  await assert.rejects(fixture({ wrong: true }).proof, /same Record/)
  await assert.rejects(fixture({ known: true }).proof, /function.timeout/)
})

test('after a Functions crash reconcile the same registration before each retry', async () => {
  async function exercise({ changed, reused, extra } = {}) {
    const ids = ['a', 'b', 'c'].map(letter => letter.repeat(32))
    if (reused) ids[2] = ids[0]
    const events = []
    let committed = false
    let attempt = 0
    const proof = await proveCommittedTimeout({
      register: async () => {
        const i = attempt++
        events.push('submit')
        committed = true
        const status = [502, 504, 200][i]
        const code = i === 0 ? 'function.upstream-failed' : 'function.timeout'
        const body = i === 2 ? { recordId: 'one' } : { code, outcomeUnknown: true, traceId: ids[i] }
        return { status, headers: { 'content-type': 'application/problem+json', 'registry-call-id': ids[i] },
          body: Buffer.from(JSON.stringify(body)) }
      },
      interrupt: () => { events.push('kill') },
      recover: async () => { events.push('restart') },
      read: async () => {
        events.push('read')
        if (extra && committed) return ['one', 'two']
        if (changed && events.includes('restart')) return ['other']
        return committed ? ['one'] : []
      },
      correlate: async id => { events.push(id) },
    })
    assert.deepEqual(events, ['read', 'submit', 'read', 'kill', ids[0], 'read', 'restart',
      'read', 'submit', ids[1], 'read', 'submit', ids[2], 'read'])
    assert.deepEqual(proof.interruption, { status: 502, outcomeUnknown: true, calls: 3 })
  }
  await exercise()
  await assert.rejects(exercise({ changed: true }), /same Record/)
  await assert.rejects(exercise({ reused: true }), /distinct call/)
  await assert.rejects(exercise({ extra: true }), /one new Record/)
})

// A host process that starts, and the gateway in front of it. As at Session, a call that never
// reaches the host keeps its pass slot, and a caller without a free slot is refused as busy.
async function startingHost(t) {
  const root = await mkdtemp(join(tmpdir(), 'served-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  await mkdir(join(root, 'audit'))
  await writeFile(join(root, 'audit/audit.jsonl'), '')
  const socket = join(root, 'host.sock')
  const problem = (status, code, headers) => ({
    status, headers: { 'content-type': 'application/problem+json', ...headers },
    body: Buffer.from(JSON.stringify({ code, outcomeUnknown: false })),
  })
  const held = { slots: 0 }
  let host
  t.after(() => host?.close())
  return {
    socket, journal: join(root, 'audit'), held,
    listen: () => new Promise(resolve => { host = createServer().listen(socket, resolve) }),
    stop: () => new Promise(resolve => host.close(() => { host = undefined; resolve() })),
    async app() {
      if (held.slots === 16) return problem(503, 'session.busy')
      if (host) return { status: 405, headers: {}, body: Buffer.alloc(0) }
      held.slots += 1
      return problem(503, 'function.not-started', { 'retry-after': '1' })
    },
  }
}

test('a wait for a slow host start leaves the session its pass slots', async t => {
  const host = await startingHost(t)
  // Twice as long as sixteen calls a tenth of a second apart, which is what a slow runner needs.
  const started = pause(3_200).then(host.listen)
  const answer = await servedAnswer({ socket: host.socket, call: () => host.app(), detail: 'The host did not answer.' })
  await started
  assert.equal(answer.status, 405)
  assert.equal(host.held.slots, 0)
})

test('a wait for a host reads a socket that a killed host left behind as not serving', async t => {
  const host = await startingHost(t)
  spawnSync(process.execPath, ['-e',
    "require('node:net').createServer().listen(process.argv[1], () => process.kill(process.pid, 'SIGKILL'))", host.socket])
  await assert.rejects(servedAnswer({
    socket: host.socket, call: () => assert.fail('The host does not listen.'), detail: 'The host did not answer.', milliseconds: 1,
  }), { message: 'The host did not answer. It does not accept a connection.' })
})

test('a host that accepts and never answers as expected is reported with its last status and code', async t => {
  const host = await startingHost(t)
  await host.listen()
  host.held.slots = 16
  await assert.rejects(servedAnswer({
    socket: host.socket, call: () => host.app(), accept: answer => answer.status === 405,
    detail: 'The host did not answer.', milliseconds: 1,
  }), { message: 'The host did not answer. It accepts connections, and its last answer was 503 session.busy.' })
})

test('the host failure proof starts the host again and reports the first failure', async t => {
  const host = await startingHost(t)
  const steps = []
  const proof = proveHostFailure({
    browser: { app: async (path, request) => request ? { status: 200, headers: {}, body: Buffer.from('{}') } : host.app() },
    route: '/route', journal: host.journal, socket: host.socket,
    compose(...args) {
      steps.push(args.join(' '))
      if (args[0] === 'start') host.listen()
    },
  })
  await assert.rejects(proof, /function\.not-started/u)
  assert.deepEqual(steps, ['stop application', 'start application'])
})

const pass = 'rsp1_abcdefgh_' + 'A'.repeat(43)
const digests = { declarationDigest: 'd'.repeat(64), bundleDigest: 'b'.repeat(64) }
const readPath = '/v1/records/businesses/synthetic-record'

async function listening(t, handler) {
  const server = createServer(handler)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  return server.address().port
}

// A stand-in door that answers as Session's pass door does, from the raw request.
function standInDoor(seen) {
  let released = false
  const refused = (outgoing, status, code) => {
    outgoing.writeHead(status, { 'registry-session-answer': '1', 'content-type': 'application/problem+json' })
    outgoing.end(JSON.stringify({ code }))
  }
  return (incoming, outgoing) => {
    const lines = incoming.rawHeaders.filter((_, index) => index % 2 === 0).map(name => name.toLowerCase())
    seen.push({ method: incoming.method, url: incoming.url, lines, headers: incoming.headers })
    const bearers = lines.filter(name => name === 'authorization').length
    const bearer = incoming.headers.authorization
    if (bearers !== 1 || bearer !== 'Bearer ' + pass) return refused(outgoing, 403, 'session.refused')
    if (incoming.headers.cookie || incoming.headers['registry-source-profile']) return refused(outgoing, 403, 'session.refused')
    if (incoming.url === '/registry-call-pass') {
      if (incoming.method !== 'DELETE') return refused(outgoing, 403, 'session.refused')
      released = true
      outgoing.writeHead(204, { 'registry-session-answer': '1' })
      return outgoing.end()
    }
    if (incoming.url.split('/').includes('..')) return refused(outgoing, 403, 'session.refused')
    if (!incoming.url.startsWith('/products/businesses/')) return refused(outgoing, 403, 'session.refused')
    if (released) return refused(outgoing, 403, 'session.call-ended')
    outgoing.writeHead(200, { 'content-type': 'application/json' })
    outgoing.end('{}')
  }
}

test('a position reports a connection, a refusal and a name it cannot resolve apart', async t => {
  const open = await listening(t, (_, outgoing) => outgoing.end())
  const closed = await listening(t, (_, outgoing) => outgoing.end())
  const server = createServer()
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const free = server.address().port
  await new Promise(resolve => server.close(resolve))
  assert.equal(await reach('127.0.0.1', open), 'connected')
  assert.equal(await reach('127.0.0.1', free), 'refused')
  assert.equal(await reach('door-probe-name.invalid', closed), 'unreachable')
})

test('the door checks send each request in the shape the door must judge, and report its answers', async t => {
  const seen = []
  const port = await listening(t, standInDoor(seen))
  const found = await doorChecks({
    door: '127.0.0.1:' + port, pass, declared: 'businesses', undeclared: 'casework', readPath, ...digests,
    headers: { 'registry-access-profile': 'business-registrar' },
  })
  assert.deepEqual(found, {
    declared: '200', undeclared: '403 session.refused', 'dot segment': '403 session.refused',
    'not a pass': '403 session.refused', 'two bearers': '403 session.refused', cookie: '403 session.refused',
    'source profile': '403 session.refused', release: '204', 'after release': '403 session.call-ended',
  })
  assert.equal(seen[2].url, '/products/businesses/../casework' + readPath)
  assert.equal(seen[4].lines.filter(name => name === 'authorization').length, 2)
  for (const request of seen) {
    assert.equal(request.headers['registry-declaration-digest'], digests.declarationDigest)
    assert.equal(request.headers['registry-bundle-digest'], digests.bundleDigest)
    assert.equal(request.headers['registry-function-authority'], 'caller')
    assert.equal(request.headers['registry-access-profile'], 'business-registrar')
  }
  assert.deepEqual(seen.at(-2), { ...seen.at(-2), method: 'DELETE', url: '/registry-call-pass' })
  assert.equal(seen.at(-2).headers['registry-function-status'], '200')
})

test('a door that admits what it must refuse shows in the answers', async t => {
  const port = await listening(t, (_, outgoing) => outgoing.end('{}'))
  const found = await doorChecks({ door: '127.0.0.1:' + port, pass, declared: 'businesses', undeclared: 'casework', readPath, ...digests })
  assert.ok(Object.values(found).every(value => value === '200'), JSON.stringify(found))
})

test('the probe answers with what it found and every cookie line, the pass from the call', async t => {
  const seen = []
  const port = await listening(t, standInDoor(seen))
  const route = '/api/functions/register-business'
  const request = new Request('http://probe' + route, {
    method: 'POST', headers: { 'registry-call-pass': pass },
    body: JSON.stringify({ readPath, accessProfile: 'business-registrar' }),
  })
  const server = createServer()
  const checksAtReach = once(server, 'connection').then(() => seen.length)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  const reachPort = server.address().port
  const response = await answer(request, {
    door: '127.0.0.1:' + port, route, declared: 'businesses', undeclared: 'casework', ...digests,
    targets: [['127.0.0.1', reachPort]],
  })
  assert.deepEqual(response.headers.getSetCookie(), cookieLines(route))
  const found = await response.json()
  assert.equal(found.door.declared, '200')
  assert.equal(found.door['after release'], '403 session.call-ended')
  assert.deepEqual(found.reach, { ['127.0.0.1:' + reachPort]: 'connected' })
  assert.equal(await checksAtReach, seen.length, 'The call pass checks must finish before the address probes.')
})

test('a door address is unix:<path> or <host>:<port>', () => {
  assert.deepEqual(addressOptions('unix:/run/registry/doors/functions/functions.sock'), { socketPath: '/run/registry/doors/functions/functions.sock' })
  assert.deepEqual(addressOptions('127.0.0.1:8130'), { host: '127.0.0.1', port: 8130 })
  for (const broken of ['/run/registry/doors/functions/functions.sock', 'http://127.0.0.1:8130', '127.0.0.1', ':8130', '127.0.0.1:0']) {
    assert.throws(() => addressOptions(broken), /unix:<path> or <host>:<port>/u, broken)
  }
})

test('the review probe separates a bad path from a missing or unknown reviewer bearer', async t => {
  const seen = []
  const live = 'synthetic-reviewer-bearer'
  const port = await listening(t, (incoming, outgoing) => {
    const { url, headers } = incoming
    seen.push([url, headers.authorization])
    if (!headers.authorization) {
      outgoing.writeHead(403, { 'registry-session-answer': '1' }).end('{"code":"session.refused"}')
    } else if (headers.authorization !== 'Bearer ' + live) {
      outgoing.writeHead(401, { 'registry-session-answer': '1' }).end('{"code":"session.expired"}')
    } else if (url.startsWith('/source/v1/proposals/')) {
      outgoing.writeHead(200).end()
    } else {
      outgoing.writeHead(403, { 'registry-session-answer': '1' }).end('{"code":"session.refused"}')
    }
  })
  const answers = await reviewChecks({ door: '127.0.0.1:' + port, authorization: 'Bearer ' + live,
    proposal: 'synthetic', profile: 'reviewer' })
  assert.deepEqual(answers, { allowed: '200', 'outside allow-list': '403 session.refused',
    'missing bearer': '403 session.refused', 'unknown bearer': '401 session.expired' })
  assert.deepEqual(seen, [
    ['/source/v1/proposals/synthetic/review-context?accessProfile=reviewer', 'Bearer ' + live],
    ['/source/v1/records?accessProfile=reviewer', 'Bearer ' + live],
    ['/source/v1/proposals/synthetic/review-context?accessProfile=reviewer', undefined],
    ['/source/v1/proposals/synthetic/review-context?accessProfile=reviewer', 'Bearer synthetic-unindexed'],
  ])
})

// The door proof joins one signed call across Session's journal and BReg's audit file.
// Here the join runs on synthetic journal lines, so a join that accepts another identifier
// cannot pass the live proof by mistake.
test('the trace join finds the returned call ID in Session and as the BReg trace ID', () => {
  const callId = 'a'.repeat(32)
  const other = 'b'.repeat(32)
  const lines = records => records.map(record => JSON.stringify({ schema: 'synthetic/v1', record })).join('\n') + '\n'
  const session = lines([
    { action: 'function-admit', outcome: 'ok', callId },
    { action: 'function-swap', outcome: 'ok', callId },
    { action: 'function-admit', outcome: 'ok', callId: other },
  ])
  const breg = lines([{ phase: 'attempt', traceId: callId }, { phase: 'attempt', traceId: other }])
  assert.deepEqual(traceJoin(callId, { session, breg }), { session: ['function-admit', 'function-swap'], breg: 1 })

  const wrong = lines([{ phase: 'attempt', traceId: other }])
  assert.throws(() => traceJoin(callId, { session, breg: wrong }), /BReg audit holds no entry with the call's trace ID/u)
  const unswapped = lines([{ action: 'function-admit', outcome: 'ok', callId }])
  assert.throws(() => traceJoin(callId, { session: unswapped, breg }), /Session journal does not hold/u)
  // An unfinished final line is skipped, as the journal reader skips it.
  assert.deepEqual(traceJoin(callId, { session, breg: breg + '{"schema":"synth' }).breg, 1)
  assert.throws(() => traceJoin('not-a-call-id', { session, breg }), /32 lowercase hex/u)
})

// The review journey's call reaches BReg as the registrar and Casework as the intake role.
test('the trace join finds a call that also reached Casework, and names each swap\'s authority', () => {
  const callId = 'c'.repeat(32)
  const other = 'd'.repeat(32)
  const lines = records => records.map(record => JSON.stringify({ schema: 'synthetic/v1', record })).join('\n') + '\n'
  const session = lines([
    { action: 'function-admit', outcome: 'ok', callId },
    { action: 'function-swap', outcome: 'ok', callId, product: 'breg', authority: 'caller' },
    { action: 'function-swap', outcome: 'ok', callId, product: 'casework', authority: 'service', serviceRole: 'intake' },
    { action: 'function-swap', outcome: 'refused', callId, product: 'casework', authority: 'caller' },
    { action: 'function-swap', outcome: 'ok', callId: other, product: 'breg', authority: 'caller' },
  ])
  const breg = lines([{ phase: 'attempt', traceId: callId }])
  const casework = lines([{ event: 'review-request-created', traceId: callId }, { event: 'x', traceId: other }])
  assert.deepEqual(traceJoin(callId, { session, breg, casework }),
    { session: ['function-admit', 'function-swap'], breg: 1, casework: 1 })
  assert.throws(() => traceJoin(callId, { session, breg, casework: lines([{ event: 'x', traceId: other }]) }),
    /Casework audit holds no entry with the call's trace ID/u)
  assert.deepEqual(callSwaps(callId, session), ['breg caller', 'casework service intake'])
})
