// The institution's intake backend on the reference host. It runs in the
// machine clients' namespace with its own machine client, files a synthetic
// application in BReg and starts the reviewed-notice run for it, or reads a
// run's status. Every token comes from the issuer through a signed client
// assertion; none is printed. Output is one JSON line without field values.
//
//   intake.mjs start APPLICANT_NAME EMAIL REQUESTED_AMOUNT
//   intake.mjs status RUN_ID
import { createHash, createPrivateKey, randomUUID, sign } from 'node:crypto'
import { readFile } from 'node:fs/promises'

const issuer = 'https://identity.reference.test:9443'
const client = 'application-intake'
const breg = 'http://127.0.0.1:8100'
const coordinator = 'http://127.0.0.1:8108'
const workflow = 'reviewed-notice'
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i

const base64urlJson = value => Buffer.from(JSON.stringify(value)).toString('base64url')

class Refusal extends Error {}

let stage = 'read the machine client key'
let status

// `as` names another machine client. Its key then stands at the same path.
export async function token(resource, scope, as = client) {
  stage = 'request a token for ' + resource
  status = undefined
  const jwk = JSON.parse(await readFile('/run/intake/key.json', 'utf8'))
  const now = Math.floor(Date.now() / 1000)
  const input = base64urlJson({ alg: 'ES256', kid: jwk.kid, typ: 'JWT' }) + '.' +
    base64urlJson({ iss: as, sub: as, aud: issuer, iat: now, exp: now + 60, jti: randomUUID() })
  const signature = sign('sha256', Buffer.from(input), {
    key: createPrivateKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363',
  }).toString('base64url')
  const response = await fetch(issuer + '/oauth2/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'client_credentials', client_id: as,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: input + '.' + signature, resource, scope,
    }),
    redirect: 'error', signal: AbortSignal.timeout(10_000),
  })
  status = response.status
  if (status !== 200) throw new Refusal()
  const body = await response.json()
  if (body.token_type !== 'Bearer' || typeof body.access_token !== 'string' || !body.access_token) throw new Refusal()
  return body.access_token
}

export async function call(label, url, bearer, { method = 'GET', body, key } = {}) {
  stage = label
  status = undefined
  const headers = { Authorization: 'Bearer ' + bearer, Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (key !== undefined) headers['Idempotency-Key'] = key
  const response = await fetch(url, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'error', signal: AbortSignal.timeout(10_000),
  })
  status = response.status
  if (!response.ok) throw new Refusal()
  return response.json()
}

// RFC 8785 for the projection's flat object of strings and integers: keys in
// code-unit order and ECMAScript number and string serialization.
function canonical(value) {
  return '{' + Object.keys(value).sort().map(name => JSON.stringify(name) + ':' + JSON.stringify(value[name])).join(',') + '}'
}

// `given` can fix the two idempotency keys and the workflow revision, so that a
// caller repeats an earlier start exactly.
export async function start(name, email, amount, given = {}) {
  const requestedAmount = Number(amount)
  if (!name || !email || !Number.isSafeInteger(requestedAmount) || requestedAmount < 0) {
    stage = 'read the application arguments'
    throw new Refusal()
  }
  const filing = await token('urn:example:applications', 'registry:applications:file')
  const created = await call('file the application', breg + '/v1/records/applications?accessProfile=intake', filing, {
    method: 'POST', key: given.applicationKey ?? randomUUID(),
    body: { data: { applicantName: name, benefitProgram: 'housing-support', requestedAmount, email, noticeAllowed: true } },
  })
  const applicationId = created.data?.recordId
  if (typeof applicationId !== 'string' || !uuid.test(applicationId)) throw new Refusal()
  const read = await call('read the application back', `${breg}/v1/records/applications/${applicationId}?accessProfile=intake`, filing)
  const record = read.data
  if (record?.recordId !== applicationId || typeof record.revisionId !== 'string' || !record.revisionId) throw new Refusal()
  const fields = record.domainData
  const projection = {
    applicantName: fields.applicantName, benefitProgram: fields.benefitProgram, requestedAmount: fields.requestedAmount,
  }
  const input = {
    applicationId,
    applicationRevision: record.revisionId,
    applicationDigest: 'sha256:' + createHash('sha256').update(canonical(projection)).digest('hex'),
  }

  const starting = await token('urn:example:coordinator', 'coordinator:start')
  const contract = await call('read the workflow contract', `${coordinator}/v1/workflows/${workflow}`, starting)
  if (contract.workflow !== workflow) throw new Refusal()
  const request = { workflow, workflowRevision: given.workflowRevision ?? contract.workflowRevision, input }
  const key = given.runKey ?? randomUUID()
  const first = await call('start the run', coordinator + '/v1/runs', starting, { method: 'POST', key, body: request })
  const repeat = await call('repeat the start', coordinator + '/v1/runs', starting, { method: 'POST', key, body: request })
  if (!uuid.test(first.runId ?? '') || repeat.runId !== first.runId) {
    stage = 'confirm the repeated start kept its run'
    throw new Refusal()
  }
  return { applicationId, runId: first.runId }
}

async function runStatus(runId) {
  if (!uuid.test(runId ?? '')) {
    stage = 'read the run argument'
    throw new Refusal()
  }
  const reading = await token('urn:example:coordinator', 'coordinator:start')
  const run = await call('read the run', `${coordinator}/v1/runs/${runId}`, reading)
  return {
    runId: run.runId, state: run.state, step: run.step ?? null, outcome: run.outcome ?? null, output: run.output ?? null,
    failureCode: run.failureCode ?? null, failurePath: run.failurePath ?? null,
  }
}

if (import.meta.main) {
  try {
    const [command, ...args] = process.argv.slice(2)
    let result
    if (command === 'start' && args.length === 3) result = await start(...args)
    else if (command === 'status' && args.length === 1) result = await runStatus(args[0])
    else {
      stage = 'choose start or status'
      throw new Refusal()
    }
    console.log(JSON.stringify(result))
  } catch (error) {
    if (!(error instanceof Refusal)) stage += ' (' + (error.cause?.code ?? error.name) + ')'
    console.error('Intake could not ' + stage + (status === undefined ? '.' : ' (HTTP ' + status + ').'))
    process.exitCode = 1
  }
}
