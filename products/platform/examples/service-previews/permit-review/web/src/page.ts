// One built page serves every actor. The preview reads the signed-in actor
// from /session/me. The gateway and products check the actor's allowed paths
// and profiles while Session keeps product tokens on the server.

type Json = Record<string, unknown>

function element<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id)
  if (!node) throw new Error('The page needs #' + id)
  return node as T
}

function text(value: FormDataEntryValue | null, maximumLength: number) {
  if (typeof value !== 'string') return undefined
  const bounded = value.trim()
  return bounded.length > 0 && bounded.length <= maximumLength ? bounded : undefined
}

function field(value: unknown, ...path: string[]): unknown {
  return path.reduce<unknown>((node, key) =>
    typeof node === 'object' && node !== null ? (node as Json)[key] : undefined, value)
}

async function call(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}) {
  const response = await fetch(path, {
    method: init.method ?? 'GET',
    credentials: 'same-origin',
    headers: {
      Accept: 'application/json',
      'Registry-Client': 'page',
      ...(init.body === undefined ? {} : { 'Content-Type': 'application/json' }),
      ...init.headers,
    },
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  })
  const body: unknown = response.status === 204 ? null : await response.json().catch(() => null)
  return { status: response.status, body }
}

const alert = element('error')
const status = element('status')

type ApplicationAttempt = {
  applicationKey: string
  startKey: string
  recordId?: string
  startBody?: { workflow: string; workflowRevision: string; input: { applicationId: string } }
}

async function applicant() {
  element('applicant').hidden = false
  const form = element<HTMLFormElement>('application')
  const submit = element<HTMLButtonElement>('submit')
  const retryStatus = element<HTMLButtonElement>('retry-status')
  // Editing the form and returning to the same details resumes the original attempt.
  const attempts = new Map<string, ApplicationAttempt>()
  let submitting = false
  let runId: string | undefined

  async function showRun(currentRunId: string) {
    retryStatus.hidden = true
    alert.textContent = ''
    try {
      await follow(currentRunId)
    } catch {
      alert.textContent = 'We could not check the review status. Try again.'
      retryStatus.hidden = false
    }
  }

  retryStatus.addEventListener('click', () => {
    if (runId && !retryStatus.hidden) void showRun(runId)
  })

  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    if (submitting || runId !== undefined) return
    alert.textContent = ''
    const data = new FormData(form)
    const activity = text(data.get('activity'), 160)
    const site = text(data.get('site'), 160)
    if (!activity || !site) {
      alert.textContent = 'Enter an activity and a site within the stated limits.'
      return
    }

    const input = { activity, site }
    const submission = JSON.stringify(input)
    let attempt = attempts.get(submission)
    if (!attempt) {
      attempt = { applicationKey: crypto.randomUUID(), startKey: crypto.randomUUID() }
      attempts.set(submission, attempt)
    }
    submitting = true
    submit.disabled = true
    try {
      if (attempt.recordId === undefined) {
        status.textContent = 'Submitting the application.'
        const submitted = await call('/registry/permits/v1/actions/submit-application', {
          method: 'POST', headers: { 'Idempotency-Key': attempt.applicationKey },
          body: { input },
        })
        const recordId = field(submitted.body, 'results', 'application', 'recordId')
        if (submitted.status !== 200 || typeof recordId !== 'string' || !recordId) throw new Error('submit')
        attempt.recordId = recordId
      }

      status.textContent = 'Starting the review.'
      // A retry after an ambiguous start must replay the selected revision.
      if (attempt.startBody === undefined) {
        const contract = await call('/registry/permit-flow/v1/workflows/permit-flow')
        const workflowRevision = field(contract.body, 'workflowRevision')
        if (contract.status !== 200 || typeof workflowRevision !== 'string' || !workflowRevision) throw new Error('workflow')
        // The run names only the application. The Coordinator reads it under
        // its own profile and reviews and decides only what it read.
        attempt.startBody = { workflow: 'permit-flow', workflowRevision, input: { applicationId: attempt.recordId } }
      }
      const started = await call('/registry/permit-flow/v1/runs', {
        method: 'POST', headers: { 'Idempotency-Key': attempt.startKey }, body: attempt.startBody,
      })
      const startedRunId = field(started.body, 'runId')
      if (started.status !== 200 || typeof startedRunId !== 'string' || !startedRunId) throw new Error('start')
      runId = startedRunId

      element('application-id').textContent = attempt.recordId
      element('run-id').textContent = runId
      element('submitted').hidden = false
      form.hidden = true
      attempts.clear()
    } catch {
      alert.textContent = attempt.recordId === undefined
        ? 'We could not confirm the application submission. Submit the same details to retry.'
        : 'We could not confirm the review started. Submit the same details to retry the review.'
    } finally {
      status.textContent = ''
      submitting = false
      submit.disabled = runId !== undefined
    }
    if (runId !== undefined) await showRun(runId)
  })

  // The applicant's own attempt to decide: Casework, not the page, refuses it.
  const attempt = element<HTMLFormElement>('decision-attempt')
  attempt.addEventListener('submit', async (event) => {
    event.preventDefault()
    const taskId = text(new FormData(attempt).get('taskId'), 64)
    if (!taskId) return
    const decided = await call('/registry/casework/v1/review-tasks/' + taskId + '/decisions', {
      method: 'POST', headers: { 'If-Match': '"1"', 'Idempotency-Key': crypto.randomUUID() },
      body: { decision: { type: 'approve', outcome: 'approved' } },
    })
    element('decision-attempt-result').textContent = decided.status === 403
      ? 'Casework refused the decision (403).'
      : 'Casework answered ' + decided.status + '.'
  })
}

async function follow(runId: string) {
  for (;;) {
    const run = await call('/registry/permit-flow/v1/runs/' + runId)
    const state = field(run.body, 'state')
    if (run.status !== 200 || typeof state !== 'string' || !state) throw new Error('poll')
    element('run-step').textContent = String(field(run.body, 'step') ?? '')
    element('run-state').textContent = state
    // Every state but these two is terminal or needs an operator.
    if (state !== 'running' && state !== 'cancel-requested') {
      element('run-outcome').textContent = String(field(run.body, 'outcome') ?? '')
      element('run-assessment').textContent = String(field(run.body, 'output', 'assessment') ?? '')
      return
    }
    await new Promise(resolve => setTimeout(resolve, 1000))
  }
}

function line(label: string, value: unknown) {
  const item = document.createElement('div')
  const term = document.createElement('dt')
  term.textContent = label
  const detail = document.createElement('dd')
  detail.textContent = String(value ?? '')
  item.append(term, detail)
  return item
}

// Casework answers one page of the queue at a time. A page can be short and
// still name a next one.
async function queuedTasks() {
  const tasks: unknown[] = []
  let cursor: unknown
  do {
    const next = typeof cursor === 'string' ? '&cursor=' + cursor : ''
    const page = await call('/registry/casework/v1/review-tasks?queue=permit-officers' + next)
    const items = field(page.body, 'items')
    if (page.status !== 200 || !Array.isArray(items)) throw new Error('tasks')
    tasks.push(...items)
    cursor = field(page.body, 'nextCursor')
  } while (typeof cursor === 'string')
  return tasks
}

// The officer sees the content under review before claiming, and claims and
// approves in two separate steps.
async function officer() {
  element('officer').hidden = false
  const list = element('tasks')
  element<HTMLButtonElement>('refresh').addEventListener('click', async () => {
    alert.textContent = ''
    const tasks = await queuedTasks().catch(() => undefined)
    if (!tasks) {
      alert.textContent = 'We could not load all tasks. Try again.'
      return
    }
    list.replaceChildren()
    for (const task of tasks) {
      const taskId = field(task, 'taskId')
      if (typeof taskId !== 'string') continue
      const context = await call('/registry/casework/v1/review-tasks/' + taskId + '/context')
      const snapshot = field(context.body, 'context', 'snapshot')
      const item = document.createElement('li')
      item.dataset.taskId = taskId
      item.dataset.applicationId = String(field(context.body, 'subject', 'id') ?? '')
      const details = document.createElement('dl')
      details.append(
        line('Activity', field(snapshot, 'activity')),
        line('Site', field(snapshot, 'site')),
        line('Application', field(context.body, 'subject', 'id')),
      )
      let revision = field(task, 'revision')
      const claim = document.createElement('button')
      claim.textContent = 'Claim'
      const approve = document.createElement('button')
      approve.textContent = 'Approve'
      approve.disabled = true
      claim.addEventListener('click', async () => {
        claim.disabled = true
        const claimed = await call('/registry/casework/v1/review-tasks/' + taskId + '/claim', {
          method: 'POST', headers: { 'If-Match': '"' + String(revision) + '"', 'Idempotency-Key': crypto.randomUUID() },
        })
        revision = field(claimed.body, 'revision')
        item.dataset.claimed = String(claimed.status)
        claim.textContent = claimed.status === 200 ? 'Claimed' : 'Casework answered ' + claimed.status
        approve.disabled = claimed.status !== 200
      })
      approve.addEventListener('click', async () => {
        approve.disabled = true
        const decided = await call('/registry/casework/v1/review-tasks/' + taskId + '/decisions', {
          method: 'POST', headers: { 'If-Match': '"' + String(revision) + '"', 'Idempotency-Key': crypto.randomUUID() },
          body: { decision: { type: 'approve', outcome: 'approved' } },
        })
        item.dataset.decided = String(decided.status)
        approve.textContent = decided.status === 204 ? 'Approved' : 'Casework answered ' + decided.status
      })
      item.append(details, claim, ' ', approve)
      list.append(item)
    }
  })

  const lookup = element<HTMLFormElement>('application-lookup')
  lookup.addEventListener('submit', async (event) => {
    event.preventDefault()
    const recordId = text(new FormData(lookup).get('applicationId'), 64)
    if (!recordId) return
    const record = await call('/registry/permits/v1/records/permit-applications/' + recordId)
    const data = field(record.body, 'data', 'domainData')
    element('register-activity').textContent = String(field(data, 'activity') ?? '')
    element('register-site').textContent = String(field(data, 'site') ?? '')
    element('register-status').textContent = String(field(data, 'status') ?? record.status)
  })
}

// The page bundles as a classic script, so it starts from one async call.
async function start() {
  const whoami = await call('/session/me')
  if (whoami.status === 401) {
    window.location.assign('/session/sign-in?return=%2F')
    return
  }
  const actor = field(whoami.body, 'claims', 'sub')
  element('actor').textContent = String(actor ?? '')
  if (actor === 'applicant') await applicant()
  else if (actor === 'officer') await officer()
  else alert.textContent = 'This page has no controls for this person.'
}

start().catch(() => {
  alert.textContent = 'This page could not start.'
})
