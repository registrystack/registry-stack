import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { RegistryError, Transport, clientSentences, describeError } from '../core.ts'
import { Client as Casework } from '../generated/casework.ts'
import { caseworkCommands, reviewTaskStatus, type CaseworkClient, type ReviewTask } from '../tasks/casework.ts'

const baseUrl = 'https://casework.example.test'
const fixture = <T = Record<string, unknown>>(name: string): T =>
  JSON.parse(readFileSync(new URL(`./fixtures/tasks/${name}.json`, import.meta.url), 'utf8'))
const open = fixture<ReviewTask>('casework-task-open')
const held = fixture<ReviewTask>('casework-task-held')
const decided = fixture<ReviewTask>('casework-task-decided')
const taskPage = fixture('casework-task-page')
const supervisionPage = fixture('casework-supervision-page')
const ownDecisions = fixture('casework-own-decisions')
const draft = fixture('casework-draft')
const asked = fixture<{ task: ReviewTask }>('casework-asked')
const context = fixture('casework-context')

const taskId = open.taskId
const taskPath = `/v1/review-tasks/${taskId}`
const traceId = '0123456789abcdef0123456789abcdef'
const traceparent = `00-${traceId}-0123456789abcdef-01`
const officer = { issuer: 'https://identity.example.test', subject: 'officer-2' }
// The headers that carry a person's credentials or select the source profile. The session part adds them.
const credentialHeaders = ['authorization', 'registry-source-authorization', 'registry-source-profile']

interface Seen { method: string; path: string; query: Record<string, string>; headers: Headers; body: string }
type Handler = (request: Seen) => Response | Promise<Response>
type Route = Handler | Response | Array<Handler | Response>

const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { traceparent } })
const empty = (status: number) => new Response(null, { status, headers: { traceparent } })
const problem = (status: number, code: string, title: string, detail: string, type: string) =>
  new Response(JSON.stringify({ type: `https://id.registrystack.org/problems/registry-casework/${type}`, title, detail, code, status, traceId }),
    { status, headers: { 'content-type': 'application/problem+json', traceparent } })
const stale = () => problem(412, 'precondition.failed', 'Precondition failed',
  'The item or directory changed since you loaded it. Reload and try again.', 'precondition/failed')
const notFound = () => problem(404, 'request.not-found', 'Route not found', 'The requested Casework route does not exist.', 'request/not-found')
const lost = (): Handler => () => { throw new TypeError('fetch failed') }

// Routes by "METHOD /path" and records every request. A route given as a list answers in turn.
// No token: these are page calls, which the session part signs.
function server(routes: Record<string, Route>, options: { accessProfile?: string } = {}) {
  const seen: Seen[] = []
  const turns = new Map<string, number>()
  const client = new Casework(new Transport({
    baseUrl,
    fetch: (async (url: string | URL | Request, init?: RequestInit) => {
      const target = new URL(String(url))
      const request: Seen = {
        method: init?.method ?? 'GET', path: target.pathname, query: Object.fromEntries(target.searchParams),
        headers: new Headers(init?.headers), body: init?.body === undefined || init.body === null ? '' : String(init.body),
      }
      seen.push(request)
      const key = `${request.method} ${request.path}`
      const route = routes[key]
      if (route === undefined) throw new Error(`unrouted ${key}`)
      const turn = turns.get(key) ?? 0
      turns.set(key, turn + 1)
      const answer = Array.isArray(route) ? route[Math.min(turn, route.length - 1)]! : route
      return typeof answer === 'function' ? answer(request) : answer.clone()
    }) as typeof fetch,
  }))
  return { seen, client, commands: caseworkCommands(client, options) }
}

const keyOf = (request: Seen) => request.headers.get('idempotency-key')
const writes = (seen: Seen[]) => seen.filter(request => request.method !== 'GET')

function noCredentials(seen: Seen[]) {
  assert.ok(seen.length > 0)
  for (const request of seen) {
    for (const name of credentialHeaders) assert.equal(request.headers.get(name), null, `${request.method} ${request.path} sent ${name}`)
    assert.equal(request.headers.get('registry-client'), 'page')
  }
}

async function refusal(promise: Promise<unknown>, code: string): Promise<RegistryError> {
  const error = await promise.then(() => assert.fail('expected a refusal'), (e: unknown) => e)
  assert.ok(error instanceof RegistryError, String(error))
  assert.equal(error.code, code)
  if (code.startsWith('client.')) {
    assert.equal(error.raisedByClient, true)
    assert.ok(Object.hasOwn(clientSentences, code), `${code} has a sentence`)
    assert.equal(describeError(error), clientSentences[code])
  } else {
    assert.equal(error.raisedByClient, false)
  }
  return error
}

test('inbox sends the filter, page size and cursor, and keeps the page status', async () => {
  const { commands, seen } = server({ 'GET /v1/review-tasks': json(taskPage) }, { accessProfile: 'licensing-officer' })
  const first = await commands.inbox({ queue: 'licensing', ownership: 'unclaimed', marker: 'answered', sort: 'due', limit: 2 })
  assert.deepEqual(first, { items: (taskPage as { items: unknown[] }).items, nextCursor: taskPage.nextCursor, status: 'complete' })
  await commands.inbox({ queue: 'licensing', cursor: first.nextCursor!, limit: 2 })
  assert.deepEqual(seen.map(({ method, path, query }) => ({ method, path, query })), [
    { method: 'GET', path: '/v1/review-tasks', query: { accessProfile: 'licensing-officer', queue: 'licensing', ownership: 'unclaimed', marker: 'answered', sort: 'due', limit: '2' } },
    { method: 'GET', path: '/v1/review-tasks', query: { accessProfile: 'licensing-officer', queue: 'licensing', cursor: first.nextCursor!, limit: '2' } },
  ])
})

test('inbox finds one subject by its five-part binding and a missing cursor reads as null', async () => {
  const { commands, seen } = server({ 'GET /v1/review-tasks': json({ items: [open], status: 'complete' }) })
  const page = await commands.inbox({
    subjectSource: open.subject.source, subjectType: open.subject.type, subjectId: open.subject.id,
    subjectVersion: open.subject.version, subjectDigest: open.subject.digest,
  })
  assert.equal(page.nextCursor, null)
  assert.deepEqual(seen[0]!.query, {
    subjectSource: open.subject.source, subjectType: open.subject.type, subjectId: open.subject.id,
    subjectVersion: open.subject.version, subjectDigest: open.subject.digest,
  })
})

test('next, holdings, own decisions and supervision read their own routes', async () => {
  const { commands, seen } = server({
    'GET /v1/review-tasks/next': [json(open), json(null)],
    'GET /v1/review-tasks/holdings': json(taskPage),
    'GET /v1/review-tasks/own-decisions': json(ownDecisions),
    'GET /v1/review-tasks/supervision': json(supervisionPage),
  })
  assert.deepEqual(await commands.next({ queue: 'licensing' }), open)
  assert.equal(await commands.next(), null)
  assert.equal((await commands.holdings({ limit: 10 })).items.length, 2)
  const decisions = await commands.ownDecisions({ queue: 'licensing', cursor: 'c-1', limit: 5 })
  assert.deepEqual(decisions, { items: (ownDecisions as { items: unknown[] }).items, nextCursor: null, status: 'complete' })
  const supervised = await commands.supervision({ queue: 'licensing', requestId: open.requestId })
  assert.equal(supervised.items[0]!.state, 'held')
  assert.deepEqual(seen.map(({ path, query }) => [path, query]), [
    ['/v1/review-tasks/next', { queue: 'licensing' }],
    ['/v1/review-tasks/next', {}],
    ['/v1/review-tasks/holdings', { limit: '10' }],
    ['/v1/review-tasks/own-decisions', { queue: 'licensing', cursor: 'c-1', limit: '5' }],
    ['/v1/review-tasks/supervision', { queue: 'licensing', requestId: open.requestId }],
  ])
})

test('next sends no sort, page size or cursor, which the register ignores', async () => {
  const { commands, seen } = server({ 'GET /v1/review-tasks/next': json(open) })
  // @ts-expect-error next takes no sort
  await commands.next({ queue: 'licensing', sort: 'due', limit: 3, cursor: 'c-1' })
  assert.deepEqual(seen[0]!.query, { queue: 'licensing' })
})

test('get and context read one task', async () => {
  const { commands, seen } = server({
    [`GET ${taskPath}`]: json(held),
    [`GET ${taskPath}/context`]: json(context),
  }, { accessProfile: 'licensing-officer' })
  assert.deepEqual(await commands.get(taskId), held)
  assert.deepEqual(await commands.context(taskId), context)
  assert.deepEqual(seen.map(({ method, path, query }) => [method, path, query]), [
    ['GET', taskPath, { accessProfile: 'licensing-officer' }],
    ['GET', `${taskPath}/context`, { accessProfile: 'licensing-officer' }],
  ])
})

test('claim sends the task revision as the precondition and a key derived from the request', async () => {
  const { commands, seen } = server({ [`POST ${taskPath}/claim`]: json(held) })
  assert.deepEqual(await commands.claim(open), held)
  const [claim] = seen
  assert.equal(claim!.headers.get('if-match'), `"${open.revision}"`)
  assert.match(keyOf(claim!) ?? '', /^rc1-[0-9a-f]{64}$/u)
  // Casework's claim takes no body, so none is sent and no content type is named.
  assert.equal(claim!.body, '')
  assert.equal(claim!.headers.get('content-type'), null)
})

test('delegate and assign name the person and an optional reason', async () => {
  const { commands, seen } = server({
    [`POST ${taskPath}/delegate`]: json(held),
    [`POST ${taskPath}/assign`]: json(held),
  })
  await commands.delegate(held, officer, { reason: 'Leave from Monday.' })
  await commands.assign({ taskId, revision: 9 }, officer)
  assert.deepEqual(seen.map(({ path, headers, body }) => [path, headers.get('if-match'), JSON.parse(body)]), [
    [`${taskPath}/delegate`, `"${held.revision}"`, { delegate: officer, reason: 'Leave from Monday.' }],
    [`${taskPath}/assign`, '"9"', { assignee: officer }],
  ])
})

test('assign takes a supervision row as the task', async () => {
  const row = (supervisionPage as { items: { taskId: string; revision: number }[] }).items[0]!
  const { commands, seen } = server({ [`POST ${taskPath}/assign`]: json(held) })
  await commands.assign(row, officer, { reason: 'Cover.' })
  assert.equal(seen[0]!.headers.get('if-match'), `"${row.revision}"`)
})

test('release gives the task back under its revision and returns the task Casework answers', async () => {
  // Release moves the revision on, and the next write sends the revision release answered.
  const released = { ...open, revision: held.revision + 1 }
  const { commands, seen } = server({
    [`POST ${taskPath}/release`]: json(released),
    [`POST ${taskPath}/claim`]: json(held),
  })
  assert.deepEqual(await commands.release(held), released)
  await commands.claim(held)
  assert.deepEqual(seen.map(({ method, path, headers, body }) => [method, path, headers.get('if-match'), body]), [
    ['POST', `${taskPath}/release`, `"${held.revision}"`, ''],
    ['POST', `${taskPath}/claim`, `"${released.revision}"`, ''],
  ])
  assert.match(keyOf(seen[0]!) ?? '', /^rc1-[0-9a-f]{64}$/u)
  assert.notEqual(keyOf(seen[0]!), keyOf(seen[1]!))
})

test('decide sends the decision and answers nothing', async () => {
  const { commands, seen } = server({ [`POST ${taskPath}/decisions`]: empty(204) })
  const decision = { type: 'approve', outcome: 'renewed', publicReason: 'All documents are in order.' } as const
  assert.equal(await commands.decide(held, decision), undefined)
  assert.deepEqual(JSON.parse(seen[0]!.body), { decision })
  assert.equal(seen[0]!.headers.get('if-match'), `"${held.revision}"`)
})

test('ask sends the text and wants and later commands use the revision it answered', async () => {
  const { commands, seen } = server({
    [`POST ${taskPath}/asks`]: json(asked),
    [`POST ${taskPath}/decisions`]: empty(204),
  })
  const request = { text: 'Please send the renewed diploma.', wants: [{ kind: 'document' as const }] }
  assert.deepEqual(await commands.ask(held, request), asked)
  await commands.decide(held, { type: 'reject', outcome: 'refused' })
  assert.deepEqual(JSON.parse(seen[0]!.body), request)
  assert.deepEqual(seen.map(r => r.headers.get('if-match')), [`"${held.revision}"`, `"${asked.task.revision}"`])
})

test('draft reads the private draft, and no saved draft reads as null', async () => {
  const { commands } = server({ [`GET ${taskPath}/draft`]: [json(draft), empty(404), notFound()] })
  assert.deepEqual(await commands.draft(taskId), draft)
  assert.equal(await commands.draft(taskId), null)
  // A problem document is a refusal, not an absent draft.
  await refusal(commands.draft(taskId), 'request.not-found')
})

test('saveDraft saves under the task revision, then reads the task the save moved on', async () => {
  const moved = { ...held, revision: held.revision + 1 }
  const { commands, seen } = server({
    [`PUT ${taskPath}/draft`]: json(draft),
    [`GET ${taskPath}`]: json(moved),
  })
  const body = { outcome: 'renewed', note: 'Checked the diploma.' }
  assert.deepEqual(await commands.saveDraft(held, body), { draft, task: moved })
  assert.deepEqual(seen.map(({ method, path }) => `${method} ${path}`), [`PUT ${taskPath}/draft`, `GET ${taskPath}`])
  assert.deepEqual(JSON.parse(seen[0]!.body), { body })
  assert.equal(seen[0]!.headers.get('if-match'), `"${held.revision}"`)
})

test('saves on one task run one at a time, each under the revision the last one left', async () => {
  let revision = held.revision
  const { commands, seen } = server({
    [`PUT ${taskPath}/draft`]: () => { revision += 1; return json(draft) },
    [`GET ${taskPath}`]: () => json({ ...held, revision }),
    [`DELETE ${taskPath}/draft`]: () => { revision += 1; return empty(204) },
  })
  // The page passes the copy it loaded every time, as an autosave does.
  const results = await Promise.all([commands.saveDraft(held, { note: 'a' }), commands.saveDraft(held, { note: 'ab' })])
  assert.deepEqual(results.map(result => result.task.revision), [held.revision + 1, held.revision + 2])
  const removed = await commands.deleteDraft(held)
  assert.equal(removed.revision, held.revision + 3)
  assert.deepEqual(writes(seen).map(r => [r.method, r.headers.get('if-match')]), [
    ['PUT', `"${held.revision}"`], ['PUT', `"${held.revision + 1}"`], ['DELETE', `"${held.revision + 2}"`],
  ])
  // Deleting the draft takes no body.
  const deleted = writes(seen).find(r => r.method === 'DELETE')!
  assert.deepEqual([deleted.body, deleted.headers.get('content-type')], ['', null])
})

test('a page copy newer than the helper\'s own is used as given', async () => {
  const { commands, seen } = server({
    [`POST ${taskPath}/claim`]: json(held),
    [`POST ${taskPath}/decisions`]: empty(204),
  })
  await commands.claim(open)
  await commands.decide({ ...held, revision: held.revision + 5 }, { type: 'approve', outcome: 'renewed' })
  assert.equal(seen[1]!.headers.get('if-match'), `"${held.revision + 5}"`)
})

test('a retry after a lost answer sends the same key, and a different request a different key', async () => {
  const { commands, seen } = server({ [`POST ${taskPath}/claim`]: [lost(), json(held)], [`POST ${taskPath}/delegate`]: json(held) })
  const error = await commands.claim(open).then(() => assert.fail('expected a lost answer'), (e: unknown) => e)
  assert.ok(error instanceof RegistryError)
  assert.equal(error.kind, 'unreachable')
  assert.equal(error.outcomeUnknown, true)
  assert.equal(error.idempotencyKey, keyOf(seen[0]!))
  await commands.claim(open)
  assert.equal(keyOf(seen[1]!), keyOf(seen[0]!))
  // After a reload a second helper derives the same key for the same request.
  const again = server({ [`POST ${taskPath}/claim`]: json(held) })
  await again.commands.claim(open)
  assert.equal(keyOf(again.seen[0]!), keyOf(seen[0]!))
  await commands.delegate(held, officer)
  assert.notEqual(keyOf(seen[2]!), keyOf(seen[0]!))
})

test('the page can pass its own key to retry an attempt', async () => {
  const { commands, seen } = server({
    [`PUT ${taskPath}/draft`]: json(draft),
    [`GET ${taskPath}`]: json(held),
    [`POST ${taskPath}/decisions`]: empty(204),
  })
  await commands.saveDraft(held, { note: 'x' }, { idempotencyKey: 'draft-attempt-1' })
  await commands.decide(held, { type: 'approve', outcome: 'renewed' }, { idempotencyKey: 'decide-attempt-1' })
  assert.deepEqual(writes(seen).map(keyOf), ['draft-attempt-1', 'decide-attempt-1'])
})

test('a register refusal surfaces unchanged', async () => {
  const { commands } = server({ [`POST ${taskPath}/claim`]: stale() })
  const error = await refusal(commands.claim(open), 'precondition.failed')
  assert.equal(error.reason, 'stale')
  assert.equal(error.status, 412)
  assert.equal(error.outcomeUnknown, false)
})

test('a saved draft whose task cannot be read again says the change was saved, and the next write reads first', async () => {
  const moved = { ...held, revision: held.revision + 1 }
  const { commands, seen } = server({
    [`PUT ${taskPath}/draft`]: json(draft),
    [`GET ${taskPath}`]: [lost(), json(moved)],
    [`POST ${taskPath}/decisions`]: empty(204),
  })
  const error = await refusal(commands.saveDraft(held, { note: 'x' }), 'client.read-after-write')
  assert.equal(error.problem?.taskId, taskId)
  assert.equal(error.idempotencyKey, keyOf(seen[0]!))
  assert.equal(error.outcomeUnknown, false)
  await commands.decide(held, { type: 'approve', outcome: 'renewed' })
  assert.deepEqual(seen.slice(2).map(r => [r.method, r.path, r.headers.get('if-match')]), [
    ['GET', taskPath, null], ['POST', `${taskPath}/decisions`, `"${moved.revision}"`],
  ])
})

test('retrying the same save after its task could not be read again sends the first request again', async () => {
  const moved = { ...held, revision: held.revision + 1 }
  for (const idempotencyKey of [undefined, 'draft-attempt-7']) {
    const { commands, seen } = server({
      [`PUT ${taskPath}/draft`]: json(draft),
      [`GET ${taskPath}`]: [lost(), json(moved)],
    })
    const keyed = idempotencyKey === undefined ? {} : { idempotencyKey }
    const error = await refusal(commands.saveDraft(held, { note: 'x' }, keyed), 'client.read-after-write')
    // The page retries the same save on the same copy of the task; Casework answers the replay as it did the first.
    const retried = await commands.saveDraft(held, { note: 'x' }, keyed)
    assert.deepEqual(retried, { draft, task: moved })
    assert.deepEqual(writes(seen).map(r => [r.headers.get('if-match'), keyOf(r), r.body]),
      Array(2).fill([`"${held.revision}"`, error.idempotencyKey, '{"body":{"note":"x"}}']), String(idempotencyKey))
    assert.deepEqual(seen.map(r => r.method), ['PUT', 'GET', 'PUT', 'GET'])
  }
})

test('retrying the same draft deletion after its task could not be read again sends the first request again', async () => {
  const moved = { ...held, revision: held.revision + 1 }
  const { commands, seen } = server({
    [`DELETE ${taskPath}/draft`]: empty(204),
    [`GET ${taskPath}`]: [lost(), lost(), json(moved)],
  })
  const first = await refusal(commands.deleteDraft(held), 'client.read-after-write')
  // A second failed read keeps the attempt, so the next retry still replays it.
  const second = await refusal(commands.deleteDraft(held), 'client.read-after-write')
  assert.equal(second.idempotencyKey, first.idempotencyKey)
  assert.deepEqual(await commands.deleteDraft(held), moved)
  assert.deepEqual(seen.map(r => r.method), ['DELETE', 'GET', 'DELETE', 'GET', 'DELETE', 'GET'])
  assert.deepEqual(writes(seen).map(r => [r.headers.get('if-match'), keyOf(r)]), Array(3).fill([`"${held.revision}"`, first.idempotencyKey]))
})

test('every repeat of a landed draft save or deletion sends its first request again', async () => {
  const moved = { ...held, revision: held.revision + 1 }
  for (const [command, reported] of [['save', false], ['save', true], ['delete', false], ['delete', true]] as const) {
    const label = `${command} ${reported}`
    const { commands, seen } = server({
      [`PUT ${taskPath}/draft`]: json(draft),
      [`DELETE ${taskPath}/draft`]: empty(204),
      [`GET ${taskPath}`]: [lost(), json(moved)],
    })
    const run = (opts: { idempotencyKey?: string } = {}) =>
      command === 'save' ? commands.saveDraft(held, { note: 'x' }, opts) : commands.deleteDraft(held, opts)
    const error = await refusal(run(), 'client.read-after-write')
    const keyed = reported ? { idempotencyKey: error.idempotencyKey! } : {}
    const expected = command === 'save' ? { draft, task: moved } : moved
    // The page retries the same attempt on the same copy twice; both replay it.
    assert.deepEqual(await run(keyed), expected, label)
    assert.deepEqual(await run(keyed), expected, label)
    assert.deepEqual(writes(seen).map(r => [r.headers.get('if-match'), keyOf(r)]), Array(3).fill([`"${held.revision}"`, error.idempotencyKey]), label)
  }
})

test('a decision ends a landed draft attempt, so a later save is sent and Casework answers it', async () => {
  const moved = { ...held, revision: held.revision + 1 }
  const { commands, seen } = server({
    [`PUT ${taskPath}/draft`]: [json(draft), stale()],
    [`GET ${taskPath}`]: [lost(), json(moved)],
    [`POST ${taskPath}/decisions`]: empty(204),
  })
  await refusal(commands.saveDraft(held, { note: 'x' }), 'client.read-after-write')
  await commands.decide(held, { type: 'approve', outcome: 'renewed' })
  await refusal(commands.saveDraft(held, { note: 'x' }), 'precondition.failed')
  assert.deepEqual(writes(seen).map(r => r.method), ['PUT', 'POST', 'PUT'])
})

test('a retry of a landed draft save replays its first request, whatever became of a write in between', async () => {
  const moved = { ...held, revision: held.revision + 1 }
  const later = { ...held, revision: held.revision + 2 }
  for (const [betweenLanded, reported] of [[true, false], [true, true], [false, false], [false, true]] as const) {
    const label = `between landed ${betweenLanded}, key reported ${reported}`
    const { commands, seen } = server({
      // Casework answers the replayed key with the answer it stored for the first save.
      [`PUT ${taskPath}/draft`]: [json(draft), new Response(null, { status: 502 }), json(draft)],
      [`GET ${taskPath}`]: [lost(), json(moved), json(betweenLanded ? later : moved)],
    })
    const error = await refusal(commands.saveDraft(held, { note: 'x' }), 'client.read-after-write')
    const between = await commands.saveDraft(held, { note: 'xy' }).then(() => assert.fail('expected a failure'), (caught: unknown) => caught)
    assert.ok(between instanceof RegistryError && between.outcomeUnknown, label)
    const keyed = reported ? { idempotencyKey: error.idempotencyKey! } : {}
    assert.deepEqual(await commands.saveDraft(held, { note: 'x' }, keyed), { draft, task: betweenLanded ? later : moved }, label)
    const [first, , replay] = writes(seen)
    assert.deepEqual([replay!.headers.get('if-match'), keyOf(replay!), replay!.body], [first!.headers.get('if-match'), keyOf(first!), first!.body], label)
    assert.equal(first!.headers.get('if-match'), `"${held.revision}"`, label)
  }
})

test('a landed draft save keeps its request through a queued write that fails', async () => {
  const moved = { ...held, revision: held.revision + 1 }
  for (const reported of [false, true]) {
    const { commands, seen } = server({
      [`PUT ${taskPath}/draft`]: [json(draft), stale(), json(draft)],
      [`GET ${taskPath}`]: [lost(), json(moved), json(moved)],
    })
    const first = commands.saveDraft(held, { note: 'x' })
    // An autosave with other text is queued behind the first save, reads the task again, and then fails.
    const queued = commands.saveDraft(held, { note: 'xy' })
    const error = await refusal(first, 'client.read-after-write')
    await refusal(queued, 'precondition.failed')
    const keyed = reported ? { idempotencyKey: error.idempotencyKey! } : {}
    assert.deepEqual(await commands.saveDraft(held, { note: 'x' }, keyed), { draft, task: moved }, String(reported))
    assert.deepEqual(writes(seen).map(r => r.headers.get('if-match')), [`"${held.revision}"`, `"${moved.revision}"`, `"${held.revision}"`], String(reported))
    assert.equal(keyOf(writes(seen)[2]!), error.idempotencyKey, String(reported))
  }
})

test('a different save after a lost follow-up read is a new request on the newer revision', async () => {
  const moved = { ...held, revision: held.revision + 1 }
  const { commands, seen } = server({
    [`PUT ${taskPath}/draft`]: json(draft),
    [`GET ${taskPath}`]: [lost(), json(moved)],
  })
  const error = await refusal(commands.saveDraft(held, { note: 'x' }), 'client.read-after-write')
  await commands.saveDraft(held, { note: 'xy' })
  const [first, second] = writes(seen)
  assert.equal(second!.headers.get('if-match'), `"${moved.revision}"`)
  assert.notEqual(keyOf(second!), error.idempotencyKey)
  assert.notEqual(keyOf(second!), keyOf(first!))
})

test('a call the generated client cannot build is a configuration refusal', async () => {
  // The generated `call` is async, so a call it cannot build rejects.
  const broken: CaseworkClient = { call: (async () => { throw new TypeError('Unknown operation') }) as CaseworkClient['call'] }
  await refusal(caseworkCommands(broken).get(taskId), 'client.unknown-operation')
  await refusal(caseworkCommands(broken).claim(open), 'client.unknown-operation')
})

test('no helper sends a credential or source profile header, and none can be passed in', async () => {
  const routes: Record<string, Route> = {
    'GET /v1/review-tasks': json(taskPage),
    'GET /v1/review-tasks/next': json(open),
    'GET /v1/review-tasks/holdings': json(taskPage),
    'GET /v1/review-tasks/own-decisions': json(ownDecisions),
    'GET /v1/review-tasks/supervision': json(supervisionPage),
    [`GET ${taskPath}`]: json(held),
    [`GET ${taskPath}/context`]: json(context),
    [`GET ${taskPath}/draft`]: json(draft),
    [`POST ${taskPath}/claim`]: json(held),
    [`POST ${taskPath}/delegate`]: json(held),
    [`POST ${taskPath}/assign`]: json(held),
    [`POST ${taskPath}/asks`]: json(asked),
    [`PUT ${taskPath}/draft`]: json(draft),
    [`DELETE ${taskPath}/draft`]: empty(204),
    [`POST ${taskPath}/decisions`]: empty(204),
    [`POST ${taskPath}/release`]: json(open),
  }
  const { commands, seen } = server(routes, { accessProfile: 'licensing-officer' })
  // A page that tries to smuggle headers through the options gets nothing sent.
  const smuggled = {
    headers: { authorization: 'Bearer x', 'registry-source-authorization': 'Bearer y', 'registry-source-profile': 'p' },
    'registry-source-profile': 'p',
  }
  const extra = smuggled as unknown as Record<string, never>
  await commands.inbox({ ...extra })
  await commands.next({ ...extra })
  await commands.holdings({ ...extra })
  await commands.ownDecisions({ ...extra })
  await commands.supervision({ ...extra })
  await commands.get(taskId, { ...extra })
  await commands.context(taskId, { ...extra })
  await commands.draft(taskId, { ...extra })
  await commands.claim(open, { ...extra })
  await commands.delegate(held, officer, { ...extra })
  await commands.assign(held, officer, { ...extra })
  await commands.ask(held, { text: 'More, please.', wants: [{ kind: 'answer' }] }, { ...extra })
  await commands.saveDraft(held, { note: 'x' }, { ...extra })
  await commands.deleteDraft(held, { ...extra })
  await commands.decide(held, { type: 'approve', outcome: 'renewed' }, { ...extra })
  await commands.release(held, { ...extra })
  noCredentials(seen)
  for (const request of seen) {
    assert.deepEqual(Object.keys(request.query).filter(name => !['accessProfile', 'limit', 'cursor'].includes(name)), [])
  }
  // The option types name no headers.
  // @ts-expect-error no helper takes headers
  await commands.get(taskId, { headers: { authorization: 'Bearer x' } }).catch(() => undefined)
})

test('reviewTaskStatus names a task open, held or decided, as the supervision view does', () => {
  assert.equal(reviewTaskStatus(open), 'open')
  assert.equal(reviewTaskStatus(held), 'held')
  assert.equal(reviewTaskStatus(decided), 'decided')
})
