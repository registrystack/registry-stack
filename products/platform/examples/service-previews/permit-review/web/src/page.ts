// One built page serves every actor. Each actor's gateway origin answers
// /_rstack/actor and relays only that actor's paths with that actor's own
// credential, so the page never holds a credential or chooses a profile.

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

async function digest(value: string) {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))
  return 'sha256:' + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

const alert = element('error')
const status = element('status')

async function applicant() {
  element('applicant').hidden = false
  const form = element<HTMLFormElement>('application')
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    const data = new FormData(form)
    const activity = text(data.get('activity'), 160)
    const site = text(data.get('site'), 160)
    if (!activity || !site) {
      alert.textContent = 'Enter an activity and a site within the stated limits.'
      return
    }
    element<HTMLButtonElement>('submit').disabled = true
    status.textContent = 'Submitting the application.'
    try {
      const submitted = await call('/registry/permits/v1/actions/submit-application', {
        method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() },
        body: { input: { activity, site } },
      })
      const recordId = field(submitted.body, 'results', 'application', 'recordId')
      if (submitted.status !== 200 || typeof recordId !== 'string') throw new Error('submit')
      const record = await call('/registry/permits/v1/records/permit-applications/' + recordId)
      const revisionId = field(record.body, 'data', 'revisionId')
      if (record.status !== 200 || typeof revisionId !== 'string') throw new Error('read')
      element('application-id').textContent = recordId

      const contract = await call('/registry/permit-flow/v1/workflows/permit-flow')
      const workflowRevision = field(contract.body, 'workflowRevision')
      if (contract.status !== 200 || typeof workflowRevision !== 'string') throw new Error('workflow')
      const started = await call('/registry/permit-flow/v1/runs', {
        method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() },
        body: {
          workflow: 'permit-flow', workflowRevision,
          input: {
            applicationId: recordId, applicationRevision: revisionId,
            applicationDigest: await digest(recordId + ':' + revisionId), activity, site,
          },
        },
      })
      const runId = field(started.body, 'runId')
      if (started.status !== 200 || typeof runId !== 'string') throw new Error('start')
      element('run-id').textContent = runId
      element('submitted').hidden = false
      form.hidden = true
      status.textContent = ''
      await follow(runId, recordId)
    } catch {
      alert.textContent = 'We could not submit the application and start its review.'
      status.textContent = ''
      element<HTMLButtonElement>('submit').disabled = false
    }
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

async function follow(runId: string, recordId: string) {
  for (;;) {
    const run = await call('/registry/permit-flow/v1/runs/' + runId)
    const state = field(run.body, 'state')
    element('run-step').textContent = String(field(run.body, 'step') ?? '')
    element('run-state').textContent = String(state ?? '')
    if (state === 'finished' || state === 'failed' || state === 'cancelled') {
      element('run-outcome').textContent = String(field(run.body, 'outcome') ?? '')
      element('run-assessment').textContent = String(field(run.body, 'output', 'assessment') ?? '')
      const record = await call('/registry/permits/v1/records/permit-applications/' + recordId)
      element('application-status').textContent = String(field(record.body, 'data', 'domainData', 'status') ?? '')
      return
    }
    await new Promise(resolve => setTimeout(resolve, 1000))
  }
}

async function officer() {
  element('officer').hidden = false
  const list = element('tasks')
  element<HTMLButtonElement>('refresh').addEventListener('click', async () => {
    const tasks = await call('/registry/casework/v1/review-tasks?queue=permit-officers')
    const items = field(tasks.body, 'items')
    list.replaceChildren()
    for (const task of Array.isArray(items) ? items : []) {
      const taskId = field(task, 'taskId')
      const revision = field(task, 'revision')
      if (typeof taskId !== 'string') continue
      const item = document.createElement('li')
      item.dataset.taskId = taskId
      const label = document.createElement('span')
      label.className = 'task-id'
      label.textContent = taskId
      const approve = document.createElement('button')
      approve.textContent = 'Claim and approve'
      approve.addEventListener('click', async () => {
        approve.disabled = true
        const claimed = await call('/registry/casework/v1/review-tasks/' + taskId + '/claim', {
          method: 'POST', headers: { 'If-Match': '"' + String(revision) + '"', 'Idempotency-Key': crypto.randomUUID() },
        })
        const claimRevision = field(claimed.body, 'revision')
        const decided = await call('/registry/casework/v1/review-tasks/' + taskId + '/decisions', {
          method: 'POST', headers: { 'If-Match': '"' + String(claimRevision) + '"', 'Idempotency-Key': crypto.randomUUID() },
          body: { decision: { type: 'approve', outcome: 'approved' } },
        })
        item.dataset.decided = String(decided.status)
        approve.textContent = decided.status === 204 ? 'Approved' : 'Casework answered ' + decided.status
      })
      item.append(label, ' ', approve)
      list.append(item)
    }
  })
}

const whoami = await call('/_rstack/actor')
const actor = field(whoami.body, 'actor')
element('actor').textContent = String(actor ?? '')
if (actor === 'applicant') await applicant()
else if (actor === 'officer') await officer()
else alert.textContent = 'This page does not know the signed-in actor.'
