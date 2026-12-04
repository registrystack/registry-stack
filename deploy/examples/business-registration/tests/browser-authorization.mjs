import { readFile } from 'node:fs/promises'

const requestId = /^(app|issuer)-[1-9][0-9]{0,7}$/u
const maxReportedRequests = 4
const resourceTypes = new Set([
  'document', 'stylesheet', 'image', 'media', 'font', 'script', 'texttrack',
  'xhr', 'fetch', 'eventsource', 'websocket', 'manifest',
])

function routeClass(scope, pathname) {
  if (scope === 'issuer' && pathname === '/oauth2/logout') return 'logout'
  if (scope === 'issuer' && pathname === '/oauth2/authorize') return 'authorize'
  if (scope === 'app' && pathname === '/session/sign-out') return 'sign-out'
  if (scope === 'app' && pathname === '/session/signed-out') return 'signed-out'
  return 'other'
}

export const browserStages = Object.freeze({
  firstSignIn: 'sign in the first registrar',
  secondSignIn: 'sign in the second registrar',
  verifyAssets: 'verify frozen browser assets',
  registerBusinesses: 'register both businesses',
  verifyReadbacks: 'verify both exact BReg readbacks',
  checkCookie: 'check the first registrar session cookie',
  signOut: 'submit the first registrar sign-out form',
  returnFromIssuer: 'return from the issuer to the signed-out page',
  refuseWithoutCookie: 'refuse the first registrar without a session cookie',
  refuseStaleCookie: 'refuse the first registrar with the stale cookie',
  requireSignIn: 'require a new issuer sign-in for the protected page',
  verifySecondSession: 'verify that the second registrar is still signed in',
  staffQueue: 'sign in the Casework administrator and staff the queue',
  seedReview: 'seed one review request with the independent machine producer',
  reviewerRead: 'sign in once and read both products as the reviewer',
  refuseReviewer: 'refuse the reviewer on a Casework administrator route',
  refuseCitizen: 'refuse the BReg-only citizen on a Casework staff route',
  collectMarkers: 'collect browser edge response markers',
  closeChromium: 'close Chromium',
})
const knownStages = new Set(Object.values(browserStages))

function responseMarkerState({ scope, responded, id }) {
  if (!responded) return 'pending'
  if (id === undefined) return 'unmarked'
  if (typeof id !== 'string' || !requestId.test(id)) return 'invalid-marker'
  return id.startsWith(scope + '-') ? 'same-scope-marker' : 'wrong-scope-marker'
}

function formatRequestState(marker, outcome) {
  return `response=${marker} request=${outcome}`
}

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

function checkedRecordedRequestIds(recordedRequests) {
  if (!Array.isArray(recordedRequests)) {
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
  return recorded
}

function unmatchedRecordedRows(recordedRequests, observedRequestIds) {
  let recorded
  try {
    recorded = checkedRecordedRequestIds(recordedRequests)
  } catch (error) {
    if (!(error instanceof BrowserAuthorizationError)) throw error
    return 'Unmatched recorded edge rows unavailable (edge records failed validation).'
  }
  // Only a same-scope response marker can tie a browser observation to a row.
  for (const id of observedRequestIds) recorded.delete(id)
  const counts = { app: 0, issuer: 0 }
  for (const id of recorded) counts[id.slice(0, id.indexOf('-'))] += 1
  return `Unmatched recorded edge rows: app=${counts.app} issuer=${counts.issuer}.`
}

export function assertBrowserAuthorizationEvidence(evidence) {
  const { observedRequestIds, recordedRequests } = evidence ?? {}
  if (!Array.isArray(observedRequestIds)) {
    throw new BrowserAuthorizationError('Browser authorization receipt is missing edge evidence.')
  }
  const recorded = checkedRecordedRequestIds(recordedRequests)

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
  #invalid = false

  constructor(limit) {
    this.#limit = limit
  }

  observe(request, scope, stage, pathname) {
    if (this.#requests.has(request) || this.#requests.size >= this.#limit) {
      this.#invalid = true
      return
    }
    this.#requests.set(request, {
      ordinal: this.#requests.size + 1,
      scope: scope === 'app' || scope === 'issuer' ? scope : 'other',
      stage: knownStages.has(stage) ? stage : 'unknown',
      route: routeClass(scope, pathname),
      responded: false, outcome: 'pending', receipt: Promise.withResolvers(),
    })
  }

  observeResponse(request, id) {
    const entry = this.#requests.get(request)
    if (!entry || entry.responded) {
      this.#invalid = true
      return
    }
    entry.id = id
    entry.responded = true
    entry.receipt.resolve()
  }

  observeRequestEnd(request, finished) {
    const entry = this.#requests.get(request)
    if (entry) entry.outcome = finished ? 'finished' : 'failed'
  }

  async waitForResponses(timeoutMs = 10_000) {
    let timer
    const deadline = new Promise(resolve => {
      timer = setTimeout(() => resolve('deadline'), timeoutMs)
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
      for (const entry of this.#requests.values()) {
        const marker = responseMarkerState(entry)
        if (marker !== 'same-scope-marker') entry.beforeClose = formatRequestState(marker, entry.outcome)
      }
    }
  }

  receipt(recordedRequests) {
    if (this.#invalid) throw new BrowserAuthorizationError('Browser request observation is incomplete or ambiguous.')
    const missing = []
    let missingCount = 0
    const observedRequestIds = []
    for (const [request, entry] of this.#requests) {
      const marker = responseMarkerState(entry)
      if (marker === 'same-scope-marker') {
        observedRequestIds.push(entry.id)
        continue
      }
      missingCount += 1
      if (missing.length < maxReportedRequests) {
        const type = request.resourceType?.()
        const resource = resourceTypes.has(type) ? type : 'other'
        const parent = request.redirectedFrom?.()
        const parentOrdinal = this.#requests.get(parent)?.ordinal ?? (parent ? 'unobserved' : 'none')
        missing.push(`request #${entry.ordinal}: no matching edge response marker before Chromium closed`
          + ` (scope=${entry.scope}, stage="${entry.stage}", route-class=${entry.route},`
          + ` resource-type=${resource}, redirect-parent-ordinal=${parentOrdinal},`
          + ` before close: ${entry.beforeClose ?? 'not observed'},`
          + ` after close: ${formatRequestState(marker, entry.outcome)})`)
      }
    }
    if (missingCount > missing.length) missing.push(`${missingCount - missing.length} more unresolved browser requests`)
    if (missing.length) {
      missing.push(unmatchedRecordedRows(recordedRequests, observedRequestIds))
      throw new BrowserAuthorizationError(missing.join('\n'))
    }
    const evidence = { observedRequestIds, recordedRequests }
    assertBrowserAuthorizationEvidence(evidence)
    return evidence
  }
}
