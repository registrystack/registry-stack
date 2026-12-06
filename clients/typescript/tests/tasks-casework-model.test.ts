import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { RegistryError, Transport } from '../core.ts'
import { Client as Casework } from '../generated/casework.ts'
import { caseworkCommands, type ReviewTask } from '../tasks/casework.ts'
import { canonical, derivedKey } from '../tasks/shared.ts'

// A small stand-in for Casework's review task writes, to check the client against idempotent replay. It models one
// task and one reviewer, and only these rules: a stored answer for a key is replayed before anything else, a key is
// scoped to its operation, and a reused key with another request is refused. A request seen for the first time
// meets a few task-state checks: a draft save or deletion needs the task held (409) and a current copy (412), and a
// deletion needs a saved draft (404); a delegation needs a current copy (412) and the task held (403); an
// assignment, which the page may make as a supervisor, needs a current copy (412). It does not model access,
// sources, retention or any other Casework check.

const fixture = <T>(name: string): T =>
  JSON.parse(readFileSync(new URL(`./fixtures/tasks/${name}.json`, import.meta.url), 'utf8'))
const held = fixture<ReviewTask>('casework-task-held')
const draftFixture = fixture<Record<string, unknown>>('casework-draft')
const reviewer = 'officer-1'
const colleague = { issuer: 'https://identity.example.test', subject: 'officer-2' }
const self = { issuer: 'https://identity.example.test', subject: reviewer }
const taskPath = `/v1/review-tasks/${held.taskId}`
const traceparent = '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01'

type Op = 'save' | 'delete' | 'delegate' | 'assign'
type Fault = 'none' | 'write-lost' | 'read-lost'
interface Stored { request: string; status: number; body: unknown; expired: boolean }

// Casework's problems as its contract states them.
const problems = {
  'idempotency.key-reused': [409, 'Idempotency key reused', 'This idempotency key was used for a different request.', 'idempotency/key-reused'],
  'idempotency.expired': [410, 'Idempotency window expired',
    'The stored response for this idempotency key has expired. Reconcile the original operation before choosing a new key.', 'idempotency/expired'],
  'review.task-not-held': [409, 'Review task not held',
    'Claim the review task before deciding it, and decide only while the claim remains current.', 'review/task-not-held'],
  'precondition.failed': [412, 'Precondition failed', 'The item or directory changed since you loaded it. Reload and try again.', 'precondition/failed'],
  'operation.not-authorized': [403, 'Operation not authorized', 'Your current Casework authority does not allow this operation.', 'operation/not-authorized'],
  'request.not-found': [404, 'Route not found', 'The requested Casework route does not exist.', 'request/not-found'],
} as const
const problem = (code: keyof typeof problems) => {
  const [status, title, detail, type] = problems[code]
  return new Response(JSON.stringify({
    type: `https://id.registrystack.org/problems/registry-casework/${type}`, title, detail, code, status, traceId: '0123456789abcdef0123456789abcdef',
  }), { status, headers: { 'content-type': 'application/problem+json', traceparent } })
}

/** One write request as Casework identifies it: the operation, the key, the precondition and the body. */
const requestOf = (op: Op, key: string, ifMatch: string | null, body: unknown) => `${op} ${key} ${ifMatch} ${canonical(body ?? null)}`

class Model {
  revision = held.revision
  holder = self
  // Whether the reviewer has a saved draft.
  drafted = false
  stored = new Map<string, Stored>()
  // Commits per request.
  commits = new Map<string, number>()
  fault: Fault = 'none'
  // The requests the current attempt sent.
  sent: string[] = []

  holdsTask(): boolean {
    return this.holder.issuer === self.issuer && this.holder.subject === self.subject
  }

  task(): ReviewTask {
    return {
      ...held, revision: this.revision, state: { held: { holder: this.holder } }, heldByCaller: this.holdsTask(),
    }
  }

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
        : method === 'POST' && path === `${taskPath}/delegate` ? 'delegate'
          : method === 'POST' && path === `${taskPath}/assign` ? 'assign' : undefined
    if (op === undefined) throw new Error(`unrouted ${method} ${path}`)
    const key = headers.get('idempotency-key')!
    const parsed = body === '' ? null : JSON.parse(body)
    const request = requestOf(op, key, headers.get('if-match'), parsed)
    this.sent.push(request)
    const found = this.stored.get(`${op} ${key}`)
    let response: Response
    if (found !== undefined) {
      response = found.request !== request ? problem('idempotency.key-reused')
        : found.expired ? problem('idempotency.expired')
          : this.answer(found.status, found.body)
    } else {
      const refusal = this.check(op, headers.get('if-match'))
      response = refusal ?? this.commit(op, key, request, parsed ?? {})
    }
    if (this.fault === 'write-lost') throw new TypeError('fetch failed')
    return response
  }

  /** The command's own task-state checks, in its order, for a request Casework has not seen. */
  check(op: Op, ifMatch: string | null): Response | undefined {
    const current = ifMatch === `"${this.revision}"`
    const holds = this.holdsTask()
    if (op === 'save' || op === 'delete') {
      if (!holds) return problem('review.task-not-held')
      if (!current) return problem('precondition.failed')
      if (op === 'delete' && !this.drafted) return problem('request.not-found')
      return undefined
    }
    if (!current) return problem('precondition.failed')
    if (op === 'delegate' && !holds) return problem('operation.not-authorized')
    return undefined
  }

  /** A first-seen request that passed its checks: the task moves on and the answer is stored under the key. */
  commit(op: Op, key: string, request: string, parsed: { body?: unknown; delegate?: typeof self; assignee?: typeof self }): Response {
    this.revision += 1
    if (op === 'save') this.drafted = true
    if (op === 'delete') this.drafted = false
    if (op === 'delegate') this.holder = parsed.delegate!
    if (op === 'assign') this.holder = parsed.assignee!
    this.commits.set(request, (this.commits.get(request) ?? 0) + 1)
    const [status, answered] = op === 'save' ? [200, { ...draftFixture, body: parsed.body }]
      : op === 'delete' ? [204, undefined] : [200, this.task()]
    this.stored.set(`${op} ${key}`, { request, status, body: answered, expired: false })
    return this.answer(status, answered)
  }

  /** Injects `idempotency.expired` for every stored key, to check how the client handles that answer. */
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

/** One page call: what it asks for, on which copy and under which key, if the page passes one. */
interface Call { id: number; op: Op; copy: ReviewTask; key?: string }
type Outcome = { ok: true; value: unknown } | { ok: false; error: RegistryError }

const bodyOf = (call: Call) => call.op === 'save' ? { body: { note: `call ${call.id}` } }
  : call.op === 'delegate' ? { delegate: colleague, reason: `call ${call.id}` }
    : call.op === 'assign' ? { assignee: self, reason: `call ${call.id}` } : undefined
const commandOf = { save: 'save-draft', delete: 'delete-draft', delegate: 'delegate', assign: 'assign' } as const

/** The request the call stands for, by the contract: its copy's revision, and its own key or the derived one. */
async function intended(call: Call): Promise<string> {
  const body = bodyOf(call)
  const key = call.key ?? await derivedKey(['casework', commandOf[call.op], held.taskId, call.copy.revision, body ?? null])
  return requestOf(call.op, key, `"${call.copy.revision}"`, body)
}

async function attempt(h: ReturnType<typeof harness>, call: Call, fault: Fault, key = call.key): Promise<Outcome> {
  h.model.fault = fault
  h.model.sent = []
  const keyed = key === undefined ? {} : { idempotencyKey: key }
  try {
    const value = call.op === 'save' ? await h.commands.saveDraft(call.copy, { note: `call ${call.id}` }, keyed)
      : call.op === 'delete' ? await h.commands.deleteDraft(call.copy, keyed)
        : call.op === 'delegate' ? await h.commands.delegate(call.copy, colleague, { ...keyed, reason: `call ${call.id}` })
          : await h.commands.assign(call.copy, self, { ...keyed, reason: `call ${call.id}` })
    return { ok: true, value }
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

/**
 * Each attempt of a call sends exactly the request the call stands for. No request is committed twice. A success
 * is reported only for a call whose request Casework committed, with the answer Casework stored for it.
 */
async function settled(h: ReturnType<typeof harness>, label: string, call: Call, outcome: Outcome) {
  const request = await intended(call)
  assert.deepEqual(h.model.sent, [request], `${label}: call ${call.id} sent another request`)
  for (const [sent, commits] of h.model.commits) assert.ok(commits <= 1, `${label}: ${sent} committed ${commits} times`)
  if (!outcome.ok) return
  assert.equal(h.model.commits.get(request), 1, `${label}: call ${call.id} succeeded but Casework did not commit it`)
  const stored = [...h.model.stored.values()].find(entry => entry.request === request)!
  if (call.op === 'save') assert.deepEqual((outcome.value as { draft: unknown }).draft, stored.body, label)
  if (call.op === 'delegate' || call.op === 'assign') assert.deepEqual(outcome.value, stored.body, label)
}

test('a retry of A after recovering B, and the other way round, commits each once', async () => {
  for (const reported of [false, true]) {
    const label = `reported ${reported}`
    const h = harness()
    // A lands and its read is lost. The page reloads, and B lands with its answer lost.
    const a: Call = { id: 1, op: 'save', copy: h.model.task() }
    const first = await attempt(h, a, 'read-lost')
    await settled(h, label, a, first)
    assert.ok(unresolved(first))
    const b: Call = { id: 2, op: 'save', copy: await h.commands.get(held.taskId) }
    const second = await attempt(h, b, 'write-lost')
    await settled(h, label, b, second)
    assert.ok(unresolved(second))
    const keyOf = (outcome: Outcome) => reported && !outcome.ok ? outcome.error.idempotencyKey : undefined
    // A is recovered on its copy, then B on its own.
    for (const [call, outcome] of [[a, first], [b, second]] as const) {
      const retried = await attempt(h, call, 'none', keyOf(outcome) ?? call.key)
      await settled(h, label, call, retried)
      assert.ok(retried.ok, label)
    }
    assert.equal(h.model.revision, held.revision + 2)
  }
})

test('a save and a delete that share a caller key are two requests Casework keeps apart', async () => {
  const h = harness()
  const save: Call = { id: 1, op: 'save', copy: h.model.task(), key: 'K' }
  const lost = await attempt(h, save, 'read-lost')
  await settled(h, 'shared key', save, lost)
  assert.ok(unresolved(lost))
  const deletion: Call = { id: 2, op: 'delete', copy: await h.commands.get(held.taskId), key: 'K' }
  const deleted = await attempt(h, deletion, 'none')
  await settled(h, 'shared key', deletion, deleted)
  assert.ok(deleted.ok)
  // Retrying the old save replays Casework's answer to that save; nothing is saved again.
  const retried = await attempt(h, save, 'none')
  await settled(h, 'shared key', save, retried)
  assert.ok(retried.ok)
  assert.equal(h.model.revision, held.revision + 2)
})

test('a delegation retried after the page took the task back is replayed, not sent again', async () => {
  const h = harness()
  const delegation: Call = { id: 1, op: 'delegate', copy: h.model.task() }
  const lost = await attempt(h, delegation, 'write-lost')
  await settled(h, 'delegate', delegation, lost)
  assert.ok(unresolved(lost))
  assert.deepEqual(h.model.holder, colleague)
  // The colleague holds the task, so this reviewer cannot save to it; as a supervisor they assign it back to themselves.
  const save: Call = { id: 2, op: 'save', copy: await h.commands.get(held.taskId) }
  assert.equal(save.copy.heldByCaller, false)
  const refused = await attempt(h, save, 'none')
  await settled(h, 'delegate', save, refused)
  assert.ok(!refused.ok && refused.error.code === 'review.task-not-held')
  const assignment: Call = { id: 3, op: 'assign', copy: save.copy }
  const assigned = await attempt(h, assignment, 'none')
  await settled(h, 'delegate', assignment, assigned)
  assert.ok(assigned.ok)
  assert.equal((assigned.value as ReviewTask).heldByCaller, true)
  // Retrying the delegation on its own copy replays it; it is not delegated a second time.
  const retried = await attempt(h, delegation, 'none')
  await settled(h, 'delegate', delegation, retried)
  assert.ok(retried.ok)
  assert.equal((retried as { value: ReviewTask }).value.revision, held.revision + 1)
  assert.equal((retried.value as ReviewTask).heldByCaller, false)
  assert.deepEqual([h.model.revision, h.model.holder], [held.revision + 2, self])
})

test('a request seen for the first time meets its own command\'s checks, in that command\'s order', async () => {
  const h = harness()
  // Deleting a draft that was never saved is refused and leaves the task as it was.
  const deletion: Call = { id: 1, op: 'delete', copy: h.model.task() }
  const missing = await attempt(h, deletion, 'none')
  await settled(h, 'order', deletion, missing)
  assert.ok(!missing.ok && missing.error.status === 404)
  assert.equal(h.model.revision, held.revision)
  // Once the task is delegated away, a fresh delegation from the former holder is stale on its old copy, and not
  // authorized on the current one. A draft save is refused because the task is not held.
  const delegation: Call = { id: 2, op: 'delegate', copy: h.model.task() }
  assert.ok((await attempt(h, delegation, 'none')).ok)
  for (const [call, code] of [[{ id: 3, op: 'delegate', copy: delegation.copy } as Call, 'precondition.failed'],
    [{ id: 4, op: 'delegate', copy: h.model.task() } as Call, 'operation.not-authorized'],
    [{ id: 5, op: 'save', copy: delegation.copy } as Call, 'review.task-not-held']] as const) {
    const refused = await attempt(h, call, 'none')
    await settled(h, 'order', call, refused)
    assert.equal(!refused.ok && refused.error.code, code, `call ${call.id}`)
  }
})

test('an injected idempotency.expired answer to a retry reaches the page as a refusal, and nothing is committed again', async () => {
  // An error injected into the stand-in to check the client's handling, not a model of Casework's retention.
  const h = harness()
  const save: Call = { id: 1, op: 'save', copy: h.model.task() }
  assert.ok(unresolved(await attempt(h, save, 'read-lost')))
  h.model.expire()
  const retried = await attempt(h, save, 'none')
  await settled(h, 'expired', save, retried)
  assert.ok(!retried.ok)
  assert.deepEqual([retried.error.status, retried.error.code], [410, 'idempotency.expired'])
  assert.equal(h.model.revision, held.revision + 1)
})

test('random sequences of saves, deletes, delegations and assignments with lost answers and retries commit no call twice', async () => {
  // A fixed seed, so a failure repeats.
  let seed = 20261205
  const next = (n: number) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n }
  const ops: Op[] = ['save', 'save', 'delete', 'delete', 'delegate', 'assign']
  const faults: Fault[] = ['none', 'write-lost', 'read-lost']
  for (let run = 0; run < 150; run += 1) {
    const label = `run ${run}`
    const h = harness()
    let copy = h.model.task()
    const pending: Array<{ call: Call; reported?: string }> = []
    const after = async (call: Call, outcome: Outcome) => {
      await settled(h, label, call, outcome)
      if (outcome.ok) {
        const value = outcome.value as ReviewTask | { task: ReviewTask }
        copy = 'task' in value ? value.task : value
      } else if (unresolved(outcome)) {
        pending.push({ call, reported: outcome.error.idempotencyKey })
      }
    }
    for (let id = 1; id <= 6; id += 1) {
      if (pending.length > 0 && next(2) === 0) {
        // Retry an earlier call on its own copy, with its own key or the one its error reported.
        const { call, reported } = pending.splice(next(pending.length), 1)[0]!
        await after(call, await attempt(h, call, faults[next(3)]!, call.key ?? (next(2) === 0 ? reported : undefined)))
        continue
      }
      if (next(3) === 0) copy = await h.commands.get(held.taskId)
      const call: Call = { id, op: ops[next(ops.length)]!, copy, ...(next(3) === 0 ? { key: `caller-${id}` } : {}) }
      await after(call, await attempt(h, call, faults[next(3)]!))
    }
    // Every call still unresolved is retried until its outcome is known.
    while (pending.length > 0) {
      const { call } = pending.shift()!
      await settled(h, label, call, await attempt(h, call, 'none'))
    }
  }
})
