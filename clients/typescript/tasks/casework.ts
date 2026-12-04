import { RegistryError, type JsonValue } from '../core.ts'
import { canonical, clientError, derivedKey, guarded } from './shared.ts'
import type {
  Client,
  Operations,
  Schema_InputDecisionKind,
  Schema_InputIssuerPrincipal,
  Schema_OwnReviewDecision,
  Schema_PageStatus,
  Schema_ReviewTask,
  Schema_ReviewTaskAskRequest,
  Schema_ReviewTaskAsked,
  Schema_ReviewTaskContext,
  Schema_ReviewTaskDraft,
  Schema_SupervisoryReviewTask,
  Schema_SupervisoryReviewTaskState,
} from '../generated/casework.ts'

export type ReviewTask = Schema_ReviewTask
export type ReviewTaskContext = Schema_ReviewTaskContext
export type ReviewTaskDraft = Schema_ReviewTaskDraft
export type ReviewTaskAsked = Schema_ReviewTaskAsked
export type ReviewTaskAskRequest = Schema_ReviewTaskAskRequest
export type ReviewDecision = Schema_InputDecisionKind
export type OwnReviewDecision = Schema_OwnReviewDecision
export type SupervisoryReviewTask = Schema_SupervisoryReviewTask
/** A person Casework names by issuer and subject, as a delegate or an assignee. */
export type ReviewPrincipal = Schema_InputIssuerPrincipal
/** `open`, `held` or `decided`: the words the supervision view serves for a task's state. */
export type ReviewTaskStatus = Schema_SupervisoryReviewTaskState

/** What a command needs of a task: its id and the revision the page read. A supervision row is enough. */
export type ReviewTaskRef = Pick<ReviewTask, 'taskId' | 'revision'>

/** One page of a list. `status` is Casework's own: `complete`, `budget-exhausted` or `source-unavailable`. */
export interface ReviewPage<T> {
  items: T[]
  nextCursor: string | null
  status: Schema_PageStatus
}

type TaskQuery = NonNullable<Operations['listReviewTasks']['input']['query']>
/** The inbox and holdings filters, typed from the generated query. */
export type ReviewTaskFilter = { [K in Exclude<keyof TaskQuery, 'accessProfile' | 'cursor' | 'limit'>]?: NonNullable<TaskQuery[K]> }
/** The next-task filter: Casework ignores sort, page size and cursor there. */
export type NextReviewTaskFilter = Omit<ReviewTaskFilter, 'sort'>

interface Paging { cursor?: string; limit?: number }
interface Signal { signal?: AbortSignal }
/**
 * A key the page passes to retry an attempt. Without one, the key is derived from the command, the task, the
 * revision it is sent under and the body, so the same request on the same copy sends the same key, also after a
 * reload.
 */
interface Keyed { idempotencyKey?: string }

/** The generated Casework client, or anything with its `call`. */
export type CaseworkClient = Pick<Client, 'call'>

/**
 * Commands a staff page runs on review tasks. None takes, accepts or sends `Authorization`,
 * `Registry-Source-Authorization` or `Registry-Source-Profile`: the page holds no token, and the session part
 * adds the reviewer's credentials and source profile on its own connection to Casework.
 */
export interface CaseworkCommands {
  /** The reviewer's list. Follow `nextCursor` unchanged for the next page. */
  inbox(opts?: ReviewTaskFilter & Paging & Signal): Promise<ReviewPage<ReviewTask>>
  /** The earliest due task the reviewer may take, or null when there is none. */
  next(opts?: NextReviewTaskFilter & Signal): Promise<ReviewTask | null>
  /** The tasks the reviewer has claimed or been assigned. */
  holdings(opts?: ReviewTaskFilter & Paging & Signal): Promise<ReviewPage<ReviewTask>>
  /** The reviewer's own retained decision receipts. */
  ownDecisions(opts?: { queue?: string } & Paging & Signal): Promise<ReviewPage<OwnReviewDecision>>
  /** The supervisor's list of tasks in the queues the team serves. */
  supervision(opts?: { queue?: string; requestId?: string } & Paging & Signal): Promise<ReviewPage<SupervisoryReviewTask>>
  get(taskId: string, opts?: Signal): Promise<ReviewTask>
  context(taskId: string, opts?: Signal): Promise<ReviewTaskContext>
  claim(task: ReviewTaskRef, opts?: Signal & Keyed): Promise<ReviewTask>
  delegate(task: ReviewTaskRef, to: ReviewPrincipal, opts?: { reason?: string } & Signal & Keyed): Promise<ReviewTask>
  assign(task: ReviewTaskRef, to: ReviewPrincipal, opts?: { reason?: string } & Signal & Keyed): Promise<ReviewTask>
  /** Records the holder's decision. Casework answers nothing: read the task again to show it decided. */
  decide(task: ReviewTaskRef, decision: ReviewDecision, opts?: Signal & Keyed): Promise<void>
  ask(task: ReviewTaskRef, request: ReviewTaskAskRequest, opts?: Signal & Keyed): Promise<ReviewTaskAsked>
  /** Gives a claimed or assigned task back to its queue. */
  release(task: ReviewTaskRef, opts?: Signal & Keyed): Promise<ReviewTask>
  /** The holder's private draft, or null when none is saved. */
  draft(taskId: string, opts?: Signal): Promise<ReviewTaskDraft | null>
  /** Saves the private draft. A save moves the task's revision on, so the task is read again and returned. */
  saveDraft(task: ReviewTaskRef, body: JsonValue, opts?: Signal & Keyed): Promise<{ draft: ReviewTaskDraft; task: ReviewTask }>
  /** Deletes the private draft and returns the task read again. */
  deleteDraft(task: ReviewTaskRef, opts?: Signal & Keyed): Promise<ReviewTask>
}

const taskFilterMembers = ['queue', 'ownership', 'marker', 'sort', 'reference', 'subjectSource', 'subjectType', 'subjectId', 'subjectVersion', 'subjectDigest'] as const
const nextFilterMembers = taskFilterMembers.filter(member => member !== 'sort')
const cacheLimit = 100

/** A draft write Casework accepted, as it was sent: its command, canonical body, revision and key, and its answer. */
interface LandedWrite { command: string; body: string; revision: number; idempotencyKey: string; answer: unknown }

function landedFrom(command: string, body: unknown, values: { headers: { 'If-Match': string }; idempotencyKey: string }, answer: unknown): LandedWrite {
  return { command, body: canonical(body ?? null), revision: Number(values.headers['If-Match'].slice(1, -1)), idempotencyKey: values.idempotencyKey, answer }
}

/** `held` for a claimed or assigned task, else the served `open` or `decided`. */
export function reviewTaskStatus(task: Pick<ReviewTask, 'state'>): ReviewTaskStatus {
  return typeof task.state === 'string' ? task.state : 'held'
}

/** Only the named members, and only those with a value: nothing else the page passes reaches the query. */
function pick(source: object, members: readonly string[]): Record<string, string | number> {
  const query: Record<string, string | number> = {}
  for (const member of members) {
    const value = (source as Record<string, unknown>)[member]
    if (typeof value === 'string' || typeof value === 'number') query[member] = value
  }
  return query
}

function pageOf<T>(data: { items: T[]; nextCursor?: string | null; status: Schema_PageStatus }): ReviewPage<T> {
  return { items: data.items, nextCursor: data.nextCursor ?? null, status: data.status }
}

/**
 * Review task commands over the generated Casework client.
 *
 * Writes are safe to retry. Every write sends the revision as `If-Match` and an `Idempotency-Key`. The key is the
 * caller's, or one derived from the command, the task, that revision and the body. After an answer is lost the
 * same call sends the same request under the same key, and Casework answers it as the first attempt did. A
 * changed body or a newer revision is a new request with a new key.
 *
 * Which revision a write sends: the page's copy, unless this instance's own earlier write left the task at a
 * newer one. Writes on one task run one at a time, so an autosave that passes the copy it loaded does not fail
 * as stale. When a write landed but the task could not be read again, the next write reads it first. If that
 * next write is the same draft save or deletion, on a copy no newer than the one it was sent on, it was already
 * saved: the command only reads the task again and keeps the first attempt's revision and key. That holds for every
 * such retry and through another write queued in between that fails; a write that succeeds ends the attempt.
 */
export function caseworkCommands(client: CaseworkClient, options: { accessProfile?: string } = {}): CaseworkCommands {
  const profile = options.accessProfile === undefined ? {} : { accessProfile: options.accessProfile }
  const query = (values: Record<string, string | number> = {}) => ({ ...profile, ...values })
  // The newest revision this instance's own writes produced, per task.
  const own = new Map<string, number>()
  // Tasks whose write landed but whose read failed: their revision is not known.
  const untrusted = new Set<string>()
  // The draft write that landed before such a failed read, per task, so every retry of the same write only
  // reads again. A recovering read keeps it; the next write that succeeds on the task ends it.
  const landed = new Map<string, LandedWrite>()
  const tails = new Map<string, Promise<void>>()

  /** The task as read: its revision is known again. A draft write that landed keeps its attempt. */
  function refreshed(task: ReviewTask): ReviewTask {
    own.delete(task.taskId)
    own.set(task.taskId, task.revision)
    if (own.size > cacheLimit) own.delete(own.keys().next().value!)
    untrusted.delete(task.taskId)
    return task
  }

  /** The task a write left, or the read that completed one: no earlier draft attempt is pending. */
  function remember(task: ReviewTask): ReviewTask {
    landed.delete(task.taskId)
    return refreshed(task)
  }

  function serial<T>(taskId: string, run: () => Promise<T>): Promise<T> {
    // After a write that may have landed, no earlier draft attempt stands: retrying one sends it, under the
    // revision this instance knows, and Casework refuses it as stale if the other write landed. The task is not
    // read first, so retrying the write whose answer was lost sends the same request under the same key.
    const result = (tails.get(taskId) ?? Promise.resolve()).then(run).catch((error: unknown) => {
      if (error instanceof RegistryError && error.outcomeUnknown) landed.delete(taskId)
      throw error
    })
    const tail = result.then(() => {}, () => {})
    tails.set(taskId, tail)
    void tail.then(() => { if (tails.get(taskId) === tail) tails.delete(taskId) })
    return result
  }

  const read = async (taskId: string, signal?: AbortSignal) =>
    (await guarded('getReviewTask', client.call('getReviewTask', { path: { taskId }, query: query(), signal }))).data

  async function revisionOf(task: ReviewTaskRef, signal?: AbortSignal): Promise<number> {
    if (untrusted.has(task.taskId)) return refreshed(await read(task.taskId, signal)).revision
    return Math.max(task.revision, own.get(task.taskId) ?? task.revision)
  }

  /** The values one write sends: the path, the profile, the precondition and the key. */
  async function sent(command: string, task: ReviewTaskRef, body: unknown, opts: Signal & Keyed) {
    const revision = await revisionOf(task, opts.signal)
    const idempotencyKey = opts.idempotencyKey ?? await derivedKey(['casework', command, task.taskId, revision, body ?? null])
    return { path: { taskId: task.taskId }, query: query(), headers: { 'If-Match': `"${revision}"` }, idempotencyKey, signal: opts.signal }
  }

  /** The same draft write as one that already landed, sent on a copy no newer than that write's revision. */
  function landedWrite(command: string, task: ReviewTaskRef, body: unknown, opts: Keyed): LandedWrite | undefined {
    const write = landed.get(task.taskId)
    if (write === undefined || write.command !== command || write.body !== canonical(body ?? null)
      || task.revision > write.revision || (opts.idempotencyKey !== undefined && opts.idempotencyKey !== write.idempotencyKey)) return undefined
    return write
  }

  function keepLanded(taskId: string, write: LandedWrite) {
    landed.delete(taskId)
    landed.set(taskId, write)
    if (landed.size > cacheLimit) landed.delete(landed.keys().next().value!)
  }

  /**
   * The read that follows a write whose answer lacks the task. If it fails the write stands, and the error says so.
   * A recovering read, for a retry of a write that already landed, keeps that write for the next retry.
   */
  async function readAfterWrite(taskId: string, write: LandedWrite, signal?: AbortSignal, recovering = false): Promise<ReviewTask> {
    const { idempotencyKey } = write
    try {
      const task = await read(taskId, signal)
      return recovering ? refreshed(task) : remember(task)
    } catch (cause) {
      if (!(cause instanceof RegistryError)) throw cause
      untrusted.add(taskId)
      keepLanded(taskId, write)
      const error = clientError({
        kind: 'unreachable', reason: cause.reason, status: cause.status, idempotencyKey, outcomeUnknown: false,
        problem: { code: 'client.read-after-write', taskId, detail: 'The change was saved, but the latest copy of the task could not be read. Read the task again.' },
      })
      error.cause = cause
      throw error
    }
  }

  const reasonOf = (reason: string | undefined) => reason === undefined ? {} : { reason }

  return {
    async inbox(opts = {}) {
      const { data } = await guarded('listReviewTasks', client.call('listReviewTasks', {
        query: query(pick(opts, [...taskFilterMembers, 'cursor', 'limit'])), signal: opts.signal,
      }))
      return pageOf(data)
    },

    async next(opts = {}) {
      const { data } = await guarded('getNextReviewTask', client.call('getNextReviewTask', {
        query: query(pick(opts, nextFilterMembers)), signal: opts.signal,
      }))
      return data
    },

    async holdings(opts = {}) {
      const { data } = await guarded('getReviewTaskHoldings', client.call('getReviewTaskHoldings', {
        query: query(pick(opts, [...taskFilterMembers, 'cursor', 'limit'])), signal: opts.signal,
      }))
      return pageOf(data)
    },

    async ownDecisions(opts = {}) {
      const { data } = await guarded('listOwnReviewDecisions', client.call('listOwnReviewDecisions', {
        query: query(pick(opts, ['queue', 'cursor', 'limit'])), signal: opts.signal,
      }))
      return pageOf(data)
    },

    async supervision(opts = {}) {
      const { data } = await guarded('listSupervisoryReviewTasks', client.call('listSupervisoryReviewTasks', {
        query: query(pick(opts, ['queue', 'requestId', 'cursor', 'limit'])), signal: opts.signal,
      }))
      return pageOf(data)
    },

    get: (taskId, opts = {}) => read(taskId, opts.signal),

    async context(taskId, opts = {}) {
      return (await guarded('getReviewTaskContext', client.call('getReviewTaskContext', { path: { taskId }, query: query(), signal: opts.signal }))).data
    },

    claim: (task, opts = {}) => serial(task.taskId, async () => {
      const values = await sent('claim', task, undefined, opts)
      return remember((await guarded('claimReviewTask', client.call('claimReviewTask', values))).data)
    }),

    delegate: (task, to, opts = {}) => serial(task.taskId, async () => {
      const body = { delegate: to, ...reasonOf(opts.reason) }
      const values = await sent('delegate', task, body, opts)
      return remember((await guarded('delegateReviewTask', client.call('delegateReviewTask', { ...values, body }))).data)
    }),

    assign: (task, to, opts = {}) => serial(task.taskId, async () => {
      const body = { assignee: to, ...reasonOf(opts.reason) }
      const values = await sent('assign', task, body, opts)
      return remember((await guarded('assignReviewTask', client.call('assignReviewTask', { ...values, body }))).data)
    }),

    decide: (task, decision, opts = {}) => serial(task.taskId, async () => {
      const body = { decision }
      const values = await sent('decide', task, body, opts)
      await guarded('decideReviewTask', client.call('decideReviewTask', { ...values, body }))
      // A decided task takes no further write from this page.
      own.delete(task.taskId)
      landed.delete(task.taskId)
    }),

    ask: (task, request, opts = {}) => serial(task.taskId, async () => {
      const body = { text: request.text, wants: request.wants }
      const values = await sent('ask', task, body, opts)
      const { data } = await guarded('askApplicant', client.call('askApplicant', { ...values, body }))
      remember(data.task)
      return data
    }),

    release: (task, opts = {}) => serial(task.taskId, async () => {
      const values = await sent('release', task, undefined, opts)
      return remember((await guarded('releaseReviewTask', client.call('releaseReviewTask', values))).data)
    }),

    async draft(taskId, opts = {}) {
      try {
        return (await guarded('getReviewDecisionDraft', client.call('getReviewDecisionDraft', { path: { taskId }, query: query(), signal: opts.signal }))).data
      } catch (error) {
        // Casework answers an empty 404 when the reviewer may read the task but saved no draft. A 404 with a
        // problem document is a refusal.
        if (error instanceof RegistryError && error.status === 404 && error.kind === 'refused' && error.problem === undefined) return null
        throw error
      }
    },

    saveDraft: (task, body, opts = {}) => serial(task.taskId, async () => {
      const sentBody = { body }
      const saved = landedWrite('save-draft', task, sentBody, opts)
      if (saved !== undefined) return { draft: saved.answer as ReviewTaskDraft, task: await readAfterWrite(task.taskId, saved, opts.signal, true) }
      const values = await sent('save-draft', task, sentBody, opts)
      const { data: draft } = await guarded('saveReviewDecisionDraft', client.call('saveReviewDecisionDraft', { ...values, body: sentBody }))
      return { draft, task: await readAfterWrite(task.taskId, landedFrom('save-draft', sentBody, values, draft), opts.signal) }
    }),

    deleteDraft: (task, opts = {}) => serial(task.taskId, async () => {
      const deleted = landedWrite('delete-draft', task, undefined, opts)
      if (deleted !== undefined) return readAfterWrite(task.taskId, deleted, opts.signal, true)
      const values = await sent('delete-draft', task, undefined, opts)
      await guarded('deleteReviewDecisionDraft', client.call('deleteReviewDecisionDraft', values))
      return readAfterWrite(task.taskId, landedFrom('delete-draft', undefined, values, null), opts.signal)
    }),
  }
}
