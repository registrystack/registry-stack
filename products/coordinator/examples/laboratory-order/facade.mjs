// SPDX-License-Identifier: Apache-2.0
// The laboratory's service facade over its own order register. It takes an
// order and answers whether the report of that order is recorded. The register
// creates the order and keeps the receipt; the facade keeps nothing.
import { createPublicKey, timingSafeEqual, verify } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'

const ORDER_FIELDS = ['application', 'revision', 'assignment', 'lot', 'visit']
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
const FINDINGS = ['passed', 'failed']
const MAXIMUM_BODY = 8 * 1024
const REGISTER_TIMEOUT_MS = 10_000

function setting(name) {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}

const register = setting('LAB_REGISTER_URL').replace(/\/$/u, '')
const registerTokenFile = setting('LAB_REGISTER_TOKEN_FILE')
const functionKey = Buffer.from((await readFile(setting('LAB_FUNCTION_KEY_FILE'), 'utf8')).trim())
const { keys } = JSON.parse(await readFile(setting('LAB_JWKS_FILE'), 'utf8'))
const issuer = setting('LAB_ISSUER')
const audience = setting('LAB_AUDIENCE')
const reportClient = setting('LAB_REPORT_CLIENT')

function bearer(request) {
  const [scheme, token] = (request.headers.authorization ?? '').split(' ')
  return scheme === 'Bearer' && token ? token : undefined
}

function mayOrder(request) {
  const presented = Buffer.from(bearer(request) ?? '')
  return presented.length === functionKey.length && timingSafeEqual(presented, functionKey)
}

// Report reads take an ES256 access token of the one client allowed to read them.
function mayReadReports(request) {
  try {
    const [header, payload, signature, ...rest] = (bearer(request) ?? '').split('.')
    if (!signature || rest.length > 0) return false
    const { alg, kid } = JSON.parse(Buffer.from(header, 'base64url'))
    const jwk = keys.find((key) => key.kid === kid)
    if (alg !== 'ES256' || !jwk) return false
    const signed = verify('sha256', Buffer.from(`${header}.${payload}`),
      { key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' },
      Buffer.from(signature, 'base64url'))
    const claims = JSON.parse(Buffer.from(payload, 'base64url'))
    return signed && claims.iss === issuer && [claims.aud].flat().includes(audience) &&
      claims.client_id === reportClient && claims.exp > Date.now() / 1000 &&
      String(claims.scope).split(' ').includes('laboratory:reports')
  } catch {
    return false
  }
}

function answer(response, status, body, headers = {}) {
  response.writeHead(status, { 'content-type': 'application/json', ...headers })
  response.end(JSON.stringify(body))
}

// Nothing was written, and the same request will be refused again.
const refused = (response, status, code) => answer(response, status, { code, outcomeUnknown: false })

// The order may or may not exist. The caller repeats it under the same key.
function unknown(response) {
  console.error('order unconfirmed')
  answer(response, 502, { code: 'order-unconfirmed', outcomeUnknown: true },
    { 'registry-function-outcome': 'unknown' })
}

async function callRegister(path, init = {}) {
  const token = (await readFile(registerTokenFile, 'utf8')).trim()
  const reply = await fetch(`${register}${path}?accessProfile=order-client`, {
    ...init,
    headers: { ...init.headers, accept: 'application/json', authorization: `Bearer ${token}` },
    redirect: 'error',
    signal: AbortSignal.timeout(REGISTER_TIMEOUT_MS),
  })
  return { status: reply.status, body: await reply.json() }
}

// The register reserves `revision`, so it keeps the application's revision as
// `applicationRevision`.
const toRegister = ({ revision, ...rest }) => ({ ...rest, applicationRevision: revision })
const fromRegister = ({ applicationRevision, ...rest }) => ({ ...rest, revision: applicationRevision })

async function readBody(request) {
  const chunks = []
  let length = 0
  for await (const chunk of request) {
    length += chunk.length
    if (length > MAXIMUM_BODY) return undefined
    chunks.push(chunk)
  }
  try {
    return JSON.parse(Buffer.concat(chunks))
  } catch {
    return undefined
  }
}

async function acceptOrder(request, response) {
  if (!mayOrder(request)) return refused(response, 401, 'caller-required')
  const order = await readBody(request)
  const key = request.headers['idempotency-key']
  if (!key || order === null || typeof order !== 'object' || Object.keys(order).length !== ORDER_FIELDS.length ||
      !ORDER_FIELDS.every((name) => typeof order[name] === 'string')) {
    return refused(response, 400, 'order-invalid')
  }
  let reply
  try {
    reply = await callRegister('/v1/actions/accept-order', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'idempotency-key': key },
      body: JSON.stringify({ input: toRegister(order) }),
    })
  } catch {
    return unknown(response)
  }
  // An order already held for this work, or an input the register rejects.
  const final = (reply.status === 409 && reply.body.code === 'mutation.conflict') ||
    (reply.status === 422 && reply.body.code === 'action.refused')
  if (final) return refused(response, 422, 'order-refused')
  const receiptId = reply.body.results?.report?.recordId
  const orderId = reply.body.results?.order?.recordId
  if (reply.status !== 200 || !uuid.test(receiptId ?? '') || !uuid.test(orderId ?? '')) {
    return unknown(response)
  }
  // The receipt names the records, not their content. Accept only what the
  // stored order holds, with a report that belongs to it.
  let stored
  let report
  try {
    stored = await record('laboratory-orders', orderId)
    report = await record('laboratory-reports', receiptId)
  } catch {
    return unknown(response)
  }
  if (!ORDER_FIELDS.every((name) => stored[name] === order[name]) || report.order !== orderId ||
      report.application !== stored.application || report.revision !== stored.revision) {
    return unknown(response)
  }
  answer(response, 200, { receiptId, ...Object.fromEntries(ORDER_FIELDS.map((name) => [name, stored[name]])) })
}

async function record(collection, id) {
  const reply = await callRegister(`/v1/records/${collection}/${id}`)
  if (reply.status !== 200) throw new Error(`status ${reply.status}`)
  return fromRegister(reply.body.data.domainData)
}

// The answer comes from the stored order and its report. The query only says
// which order the caller believes it is asking about, and must agree with them.
async function readReport(request, response, query) {
  if (!mayReadReports(request)) return refused(response, 401, 'caller-required')
  const receiptId = query.get('receiptId')
  if (!uuid.test(receiptId ?? '') || !ORDER_FIELDS.every((name) => query.get(name))) {
    return refused(response, 400, 'report-query-invalid')
  }
  let report
  let order
  try {
    report = await record('laboratory-reports', receiptId)
    if (!uuid.test(report.order ?? '')) throw new Error('report without an order')
    order = await record('laboratory-orders', report.order)
  } catch {
    console.error('report unavailable')
    return answer(response, 502, { code: 'report-unavailable' })
  }
  const sameWork = ORDER_FIELDS.every((name) => query.get(name) === order[name]) &&
    report.application === order.application && report.revision === order.revision
  const recorded = report.state === 'recorded' &&
    ['assignment', 'lot', 'visit'].every((name) => report[name] === order[name]) &&
    FINDINGS.includes(report.cleaning) && FINDINGS.includes(report.germination)
  if (!sameWork || !(recorded || report.state === 'pending')) {
    return answer(response, 409, { code: 'report-mismatched' })
  }
  answer(response, 200, {
    receiptId,
    ...Object.fromEntries(ORDER_FIELDS.map((name) => [name, order[name]])),
    state: report.state,
    ...(recorded && { cleaning: report.cleaning, germination: report.germination }),
  })
}

const server = createServer((request, response) => {
  const url = new URL(request.url, 'http://facade.invalid')
  let handled
  if (request.method === 'POST' && url.pathname === '/functions/accept-order') {
    handled = acceptOrder(request, response)
  } else if (request.method === 'GET' && url.pathname === '/reports') {
    handled = readReport(request, response, url.searchParams)
  } else {
    return refused(response, 404, 'not-found')
  }
  handled.catch(() => {
    console.error('request failed')
    response.destroy()
  })
})

// Loopback only. A deployment puts its own TLS termination in front.
server.listen(Number(process.env.LAB_PORT ?? 8120), '127.0.0.1', () => {
  console.log(`http://127.0.0.1:${server.address().port}`)
})
