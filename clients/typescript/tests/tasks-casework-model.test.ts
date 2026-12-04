import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { RegistryError, Transport } from '../core.ts'
import { Client as Casework } from '../generated/casework.ts'
import { caseworkCommands, type ReviewTask } from '../tasks/casework.ts'

// A small model of Casework's review task writes, to check the commands against its idempotency rules: a key is
// scoped to its operation, a reused key with another request is refused, the stored answer is replayed before the
// revision is checked, an expired answer gives 410, and a write on a moved task is stale.

const fixture = <T>(name: string): T =>
  JSON.parse(readFileSync(new URL(`./fixtures/tasks/${name}.json`, import.meta.url), 'utf8'))
const held = fixture<ReviewTask>('casework-task-held')
const draftFixture = fixture<Record<string, unknown>>('casework-draft')
const officer = { issuer: 'https://identity.example.test', subject: 'officer-2' }
const taskPath = `/v1/review-tasks/${held.taskId}`
const traceparent = '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01'

type Op = 'save' | 'delete' | 'delegate'
type Fault = 'none' | 'write-lost' | 'read-lost'
interface Stored { hash: string; status: number; body: unknown; expired: boolean; identity: string }

// Casework's problems as its contract states them.
const problems = {
  'idempotency.key-reused': [409, 'Idempotency key reused', 'This idempotency key was used for a different request.', 'idempotency/key-reused'],
  'idempotency.expired': [410, 'Idempotency window expired',
    'The stored response for this idempotency key has expired. Reconcile the original operation before choosing a new key.', 'idempotency/expired'],
  'precondition.failed': [412, 'Precondition failed', 'The item or directory changed since you loaded it. Reload and try again.', 'precondition/failed'],
} as const
const problem = (code: keyof typeof problems) => {
  const [status, title, detail, type] = problems[code]
  return new Response(JSON.stringify({
    type: `https://id.registrystack.org/problems/registry-casework/${type}`, title, detail, code, status, traceId: '0123456789abcdef0123456789abcdef',
  }), { status, headers: { 'content-type': 'application/problem+json', traceparent } })
}

class Model {
  revision = held.revision
  stored = new Map<string, Stored>()
  // Commits per page call, and per request identity (operation, key and request).
  commitsByCall = new Map<number, number>()
  commitsByIdentity = new Map<string, number>()
  call = 0
  fault: Fault = 'none'
  // The request identity of the write the current attempt sent, if it sent one.
  sent: string | undefined

  task(): ReviewTask { return { ...held, revision: this.revision } }

  answer(status: number, body: unknown): Response {
    return body === undefined ? new Response(null, { status, headers: { traceparent } }) : Response.json(body, { status, headers: { traceparent } })
  }

  handle(method: string, path: string, headers: Headers, body: string): Response {
    if (method === 'GET' && path === taskPath) {
      if (this.fault === 'read-lost') throw new TypeError('fetch failed')
      return this.answer(200, this.task())
    }
    const op: Op | undefined = method === 'PUT' && path === `${taskPath}/draft` ? 'save'
      : method === 'DELETE' && path === `${taskPath}/draft` ? 'delete'
        : method === 'POST' && path === `${taskPath}/delegate` ? 'delegate' : undefined
    if (op === undefined) throw new Error(`unrouted ${method} ${path}`)
    const key = headers.get('idempotency-key')!
    const hash = `${headers.get('if-match')} ${body}`
    const identity = `${op} ${key} ${hash}`
    this.sent = identity
    const found = this.stored.get(`${op} ${key}`)
    let response: Response
    if (found !== undefined) {
      response = found.hash !== hash ? problem('idempotency.key-reused')
        : found.expired ? problem('idempotency.expired')
          : this.answer(found.status, found.body)
    } else if (headers.get('if-match') !== `"${this.revision}"`) {
      response = problem('precondition.failed')
    } else {
      this.revision += 1
      this.commitsByCall.set(this.call, (this.commitsByCall.get(this.call) ?? 0) + 1)
      this.commitsByIdentity.set(identity, (this.commitsByIdentity.get(identity) ?? 0) + 1)
      const [status, answered] = op === 'save' ? [200, { ...draftFixture, body: JSON.parse(body).body }]
        : op === 'delete' ? [204, undefined] : [200, this.task()]
      this.stored.set(`${op} ${key}`, { hash, status, body: answered, expired: false, identity })
      response = this.answer(status, answered)
    }
    if (this.fault === 'write-lost') throw new TypeError('fetch failed')
    return response
  }

  expire() { for (const stored of this.stored.values()) stored.expired = true }
}

function harness() {
  const model = new Model()
  const client = new Casework(new Transport({
    baseUrl: 'https://casework.example.test',
    fetch: (async (url: string | URL | Request, init?: RequestInit) => {
      const body = init?.body === undefined || init.body === null ? '' : String(init.body)
      return model.handle(init?.method ?? 'GET', new URL(String(url)).pathname, new Headers(init?.headers), body)
    }) as typeof fetch,
  }))
  return { model, commands: caseworkCommands(client) }
}

type Outcome = { ok: true; value: unknown; sent?: string } | { ok: false; error: RegistryError }

/** One page call: its operation, the copy and key it is sent with, and the fault each attempt meets. */
async function attempt(h: ReturnType<typeof harness>, id: number, op: Op, copy: ReviewTask, key: string | undefined, fault: Fault): Promise<Outcome> {
  h.model.call = id
  h.model.fault = fault
  h.model.sent = undefined
  const keyed = key === undefined ? {} : { idempotencyKey: key }
  try {
    const value = op === 'save' ? await h.commands.saveDraft(copy, { note: `call ${id}` }, keyed)
      : op === 'delete' ? await h.commands.deleteDraft(copy, keyed)
        : await h.commands.delegate(copy, officer, { ...keyed, reason: `call ${id}` })
    return { ok: true, value, sent: h.model.sent }
  } catch (error) {
    assert.ok(error instanceof RegistryError, String(error))
    return { ok: false, error }
  } finally {
    h.model.fault = 'none'
  }
}

// The page retries a call whose outcome it cannot know, on the same copy, with its own key or the one reported.
const unresolved = (outcome: Outcome) => !outcome.ok
  && (outcome.error.outcomeUnknown || outcome.error.problem?.code === 'client.read-after-write')

/** No call and no request is committed twice, and every success is for a request Casework committed. */
function check(h: ReturnType<typeof harness>, label: string, successes: Outcome[] = []) {
  for (const [call, commits] of h.model.commitsByCall) assert.ok(commits <= 1, `${label}: call ${call} committed ${commits} times`)
  for (const [identity, commits] of h.model.commitsByIdentity) assert.ok(commits <= 1, `${label}: ${identity} committed ${commits} times`)
  for (const success of successes) {
    assert.ok(success.ok && success.sent !== undefined && h.model.commitsByIdentity.get(success.sent) === 1,
      `${label}: a success was reported for a request Casework did not commit`)
  }
}

test('a retry of A after recovering B, and the other way round, commits each once', async () => {
  for (const reported of [false, true]) {
    const h = harness()
    const initial = h.model.task()
    // A lands and its read is lost. The page reloads and B lands with its answer lost.
    const a = await attempt(h, 1, 'save', initial, undefined, 'read-lost')
    assert.ok(unresolved(a))
    const reloaded = await h.commands.get(held.taskId)
    const b = await attempt(h, 2, 'save', reloaded, undefined, 'write-lost')
    assert.ok(unresolved(b))
    const keyOf = (outcome: Outcome) => reported && !outcome.ok ? outcome.error.idempotencyKey : undefined
    // A is recovered on its copy, then B is retried on its own.
    const ra = await attempt(h, 1, 'save', initial, keyOf(a), 'none')
    const rb = await attempt(h, 2, 'save', reloaded, keyOf(b), 'none')
    assert.ok(ra.ok && rb.ok, String(reported))
    assert.equal(h.model.revision, held.revision + 2)
    check(h, `reported ${reported}`, [ra, rb])
  }
})

test('a save and a delete that share a caller key are two requests Casework keeps apart', async () => {
  const h = harness()
  const initial = h.model.task()
  const save = await attempt(h, 1, 'save', initial, 'K', 'read-lost')
  assert.ok(unresolved(save))
  const reloaded = await h.commands.get(held.taskId)
  const deletion = await attempt(h, 2, 'delete', reloaded, 'K', 'none')
  assert.ok(deletion.ok)
  // Retrying the old save replays Casework's answer to that save; nothing is saved again.
  const retried = await attempt(h, 1, 'save', initial, 'K', 'none')
  assert.ok(retried.ok)
  assert.equal(h.model.revision, held.revision + 2)
  check(h, 'shared key', [deletion, retried])
})

test('a delegation retried after another write landed is replayed, not sent again', async () => {
  const h = harness()
  const initial = h.model.task()
  const delegated = await attempt(h, 1, 'delegate', initial, undefined, 'write-lost')
  assert.ok(unresolved(delegated))
  const reloaded = await h.commands.get(held.taskId)
  assert.ok((await attempt(h, 2, 'save', reloaded, undefined, 'none')).ok)
  const retried = await attempt(h, 1, 'delegate', initial, undefined, 'none')
  assert.ok(retried.ok)
  assert.deepEqual((retried as { value: ReviewTask }).value.revision, held.revision + 1)
  assert.equal(h.model.revision, held.revision + 2)
  check(h, 'delegate', [retried])
})

test('once Casework no longer keeps the first answer, a retry is refused as expired', async () => {
  const h = harness()
  const initial = h.model.task()
  assert.ok(unresolved(await attempt(h, 1, 'save', initial, undefined, 'read-lost')))
  h.model.expire()
  const retried = await attempt(h, 1, 'save', initial, undefined, 'none')
  assert.ok(!retried.ok)
  assert.deepEqual([retried.error.status, retried.error.code], [410, 'idempotency.expired'])
  assert.equal(h.model.revision, held.revision + 1)
})

test('random sequences of saves, deletes and delegations with lost answers and retries commit no call twice', async () => {
  // A fixed seed, so a failure repeats.
  let seed = 20261205
  const next = (n: number) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n }
  const ops: Op[] = ['save', 'delete', 'delegate']
  const faults: Fault[] = ['none', 'write-lost', 'read-lost']
  for (let run = 0; run < 150; run += 1) {
    const h = harness()
    let copy = h.model.task()
    const successes: Outcome[] = []
    const pending: Array<{ id: number; op: Op; copy: ReviewTask; key?: string; reported?: string }> = []
    const settle = (outcome: Outcome, call: { id: number; op: Op; copy: ReviewTask; key?: string }) => {
      if (outcome.ok) {
        successes.push(outcome)
        const value = outcome.value as ReviewTask | { task: ReviewTask } | undefined
        if (value !== undefined) copy = 'task' in value ? value.task : value
      } else if (unresolved(outcome)) {
        pending.push({ ...call, reported: outcome.error.idempotencyKey })
      }
    }
    for (let id = 1; id <= 6; id += 1) {
      if (pending.length > 0 && next(2) === 0) {
        // Retry an earlier call on its own copy, with its own key or the one its error reported.
        const call = pending.splice(next(pending.length), 1)[0]!
        settle(await attempt(h, call.id, call.op, call.copy, call.key ?? (next(2) === 0 ? call.reported : undefined), faults[next(3)]!), call)
        continue
      }
      if (next(3) === 0) copy = await h.commands.get(held.taskId)
      const call = { id, op: ops[next(3)]!, copy, key: next(3) === 0 ? `caller-${id}` : undefined }
      settle(await attempt(h, call.id, call.op, call.copy, call.key, faults[next(3)]!), call)
    }
    // Every call still unresolved is retried until its outcome is known.
    while (pending.length > 0) {
      const call = pending.shift()!
      const outcome = await attempt(h, call.id, call.op, call.copy, call.key, 'none')
      if (outcome.ok) successes.push(outcome)
    }
    check(h, `run ${run}`, successes)
  }
})
