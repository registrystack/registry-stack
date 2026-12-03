import { readFile } from 'node:fs/promises'

const requestId = /^(app|issuer)-[1-9][0-9]{0,7}$/u

export class BrowserAuthorizationError extends Error {}

export async function readBrowserAuthorizationRecords(path, maxRows) {
  try {
    const data = await readFile(path, 'utf8')
    if (!data.endsWith('\n') || data.length > maxRows * 80) throw new Error()
    const lines = data.slice(0, -1).split('\n')
    if (lines.length > maxRows) throw new Error()
    return lines.map(line => JSON.parse(line))
  } catch {
    throw new BrowserAuthorizationError('Browser edge records missing, incomplete, or invalid.')
  }
}

export function assertBrowserAuthorizationEvidence(evidence) {
  const { observedRequestIds, recordedRequests } = evidence ?? {}
  if (!Array.isArray(observedRequestIds) || !Array.isArray(recordedRequests)) {
    throw new BrowserAuthorizationError('Browser authorization receipt is missing edge evidence.')
  }

  const recorded = new Set()
  const counts = { app: 0, issuer: 0 }
  const present = []
  for (const row of recordedRequests) {
    const { id, headerNames } = row ?? {}
    if (typeof id !== 'string' || !requestId.test(id) || recorded.has(id)
      || Object.keys(row).length !== 2 || !Array.isArray(headerNames)
      || headerNames.length > 1 || (headerNames.length === 1 && headerNames[0] !== 'authorization')) {
      throw new BrowserAuthorizationError('Browser edge record is invalid or duplicated.')
    }
    const scope = id.slice(0, id.indexOf('-'))
    counts[scope] += 1
    if (id !== `${scope}-${counts[scope]}`) {
      throw new BrowserAuthorizationError('Browser edge record sequence is incomplete or out of order.')
    }
    recorded.add(id)
    if (headerNames.length === 1) present.push(`${id}: Authorization header present at the browser edge`)
  }
  if (present.length) throw new BrowserAuthorizationError(present.join('\n'))

  const observed = new Set()
  const scopes = new Set()
  for (const id of observedRequestIds) {
    if (!recorded.has(id) || observed.has(id)) {
      throw new BrowserAuthorizationError('Browser request has a missing or duplicated edge record.')
    }
    observed.add(id)
    scopes.add(id.slice(0, id.indexOf('-')))
  }
  if (!scopes.has('app') || !scopes.has('issuer')) {
    throw new BrowserAuthorizationError('Browser receipt requires both application and issuer requests.')
  }
}

export class BrowserAuthorizationEvidence {
  #requests = new Map()
  #limit
  #cutoff = 0
  #invalid = false

  constructor(limit) {
    this.#limit = limit
  }

  observe(request, scope) {
    if (this.#requests.has(request) || this.#requests.size >= this.#limit) {
      this.#invalid = true
      return
    }
    this.#requests.set(request, { scope, receipt: Promise.withResolvers() })
  }

  observeResponse(request, id) {
    const entry = this.#requests.get(request)
    if (!entry || entry.respondedAt !== undefined) {
      this.#invalid = true
      return
    }
    entry.id = id
    entry.respondedAt = performance.now()
    entry.receipt.resolve()
  }

  async waitForResponses(timeoutMs = 10_000) {
    this.#cutoff = performance.now() + timeoutMs
    let timer
    const deadline = new Promise(resolve => {
      timer = setTimeout(() => {
        this.#cutoff = Math.min(this.#cutoff, performance.now())
        resolve('deadline')
      }, timeoutMs)
    })
    try {
      let checked = 0
      while (checked < this.#requests.size && !this.#invalid) {
        const batch = [...this.#requests.values()].slice(checked)
        const completed = Promise.all(batch.map(entry => entry.receipt.promise))
        if (await Promise.race([completed, deadline]) === 'deadline') return
        checked += batch.length
      }
    } finally {
      clearTimeout(timer)
    }
  }

  receipt(recordedRequests) {
    if (this.#invalid) throw new BrowserAuthorizationError('Browser request observation is incomplete or ambiguous.')
    const missing = []
    const observedRequestIds = []
    for (const [index, { scope, id, respondedAt }] of [...this.#requests.values()].entries()) {
      if ((scope !== 'app' && scope !== 'issuer') || typeof id !== 'string' || !id.startsWith(scope + '-')
        || !requestId.test(id) || respondedAt >= this.#cutoff) {
        missing.push(`request #${index + 1}: no matching edge response marker within the inspection deadline`)
      } else {
        observedRequestIds.push(id)
      }
    }
    if (missing.length) throw new BrowserAuthorizationError(missing.join('\n'))
    const evidence = { observedRequestIds, recordedRequests }
    assertBrowserAuthorizationEvidence(evidence)
    return evidence
  }
}
