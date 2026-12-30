// One page for both people. The gateway and the products check what each may do.

function element<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id)
  if (!node) throw new Error('The page needs #' + id)
  return node as T
}

function field(value: unknown, ...path: string[]): unknown {
  return path.reduce<unknown>((node, key) =>
    typeof node === 'object' && node !== null ? (node as Record<string, unknown>)[key] : undefined, value)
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
  return { status: response.status, etag: response.headers.get('etag'), body }
}

const alert = element('error')
const status = element('status')

function applicant() {
  element('applicant').hidden = false
  const form = element<HTMLFormElement>('request')
  const submit = element<HTMLButtonElement>('submit')
  // The same details use the same keys, so a retry sends no second request.
  const keys = new Map<string, string>()
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    const data = new FormData(form)
    const input = { activity: String(data.get('activity')).trim(), site: String(data.get('site')).trim() }
    const details = JSON.stringify(input)
    const key = keys.get(details) ?? crypto.randomUUID()
    keys.set(details, key)
    submit.disabled = true
    try {
      const started = await call('/registry/permits/v1/actions/request-permit/proposals', {
        method: 'POST', headers: { 'Idempotency-Key': key }, body: { input },
      })
      const proposal = field(started.body, 'id')
      if (started.status !== 201 || typeof proposal !== 'string' || !started.etag) throw new Error('start')
      const submitted = await call('/registry/permits/v1/proposals/' + proposal + '/submit', {
        method: 'POST', headers: { 'Idempotency-Key': key + '-submit', 'If-Match': started.etag }, body: {},
      })
      if (submitted.status !== 200) throw new Error('submit')
      status.textContent = 'Request sent. An officer will review it.'
      form.hidden = true
    } catch {
      alert.textContent = 'We could not confirm the request. Send the same details again.'
      submit.disabled = false
    }
  })
}

async function decide(taskId: string, revision: unknown) {
  const path = '/registry/casework/v1/review-tasks/' + taskId
  const claimed = await call(path + '/claim', {
    method: 'POST', headers: { 'If-Match': '"' + String(revision) + '"', 'Idempotency-Key': crypto.randomUUID() },
  })
  if (claimed.status !== 200) return false
  const decided = await call(path + '/decisions', {
    method: 'POST',
    headers: { 'If-Match': '"' + String(field(claimed.body, 'revision')) + '"', 'Idempotency-Key': crypto.randomUUID() },
    body: { decision: { type: 'approve', outcome: 'approved' } },
  })
  return decided.status === 204
}

function officer() {
  element('officer').hidden = false
  const list = element('tasks')
  element('refresh').addEventListener('click', async () => {
    alert.textContent = ''
    const page = await call('/registry/casework/v1/review-tasks?queue=permits')
    const tasks = field(page.body, 'items')
    if (page.status !== 200 || !Array.isArray(tasks)) {
      alert.textContent = 'We could not load the tasks. Try again.'
      return
    }
    list.replaceChildren()
    status.textContent = tasks.length ? '' : 'No tasks are waiting for review.'
    for (const task of tasks) {
      const taskId = String(field(task, 'taskId'))
      const context = await call('/registry/casework/v1/review-tasks/' + taskId + '/context')
      const shown = field(context.body, 'context', 'projection', 'display')
      const item = document.createElement('li')
      item.dataset.taskId = taskId
      item.append(String(field(shown, 'activity') ?? 'Request') + ', ' + String(field(shown, 'site') ?? '') + ' ')
      const approve = document.createElement('button')
      approve.textContent = 'Approve'
      approve.addEventListener('click', async () => {
        approve.disabled = true
        approve.textContent = await decide(taskId, field(task, 'revision')) ? 'Approved' : 'Not approved. Show tasks again.'
      })
      item.append(approve)
      list.append(item)
    }
  })
}

async function start() {
  const whoami = await call('/session/me')
  if (whoami.status === 401) {
    window.location.assign('/session/sign-in?return=%2F')
    return
  }
  const actor = field(whoami.body, 'claims', 'sub')
  element('actor').textContent = String(actor ?? '')
  if (actor === 'applicant') applicant()
  else if (actor === 'officer') officer()
  else alert.textContent = 'This page has no controls for this person.'
}

start().catch(() => {
  alert.textContent = 'This page could not start.'
})
