import { createPrivateKey, randomUUID, sign } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'

const workflow = 'reference-coordinator'
const outcome = 'issuer-checked'
const issuer = 'https://identity.reference.test:9443'
// register-business answers the Coordinator before any registry call: a caller
// that is not a person gets 403 with no body, which the workflow records with an
// empty message.
const expectedOutput = { issuer, functionStatus: 403, functionMessage: '' }
const service = 'http://127.0.0.1:8108'

const exactOutput = output => output !== null && typeof output === 'object'
  && Object.keys(output).length === Object.keys(expectedOutput).length
  && Object.entries(expectedOutput).every(([name, value]) => output[name] === value)

// Which step a run stopped or waits at, and what the function answered, so a
// failed proof shows whether the call step or another one decided. Only a step
// identifier and an HTTP status are printed, never other run data.
const atStep = readback => typeof readback.step === 'string' && /^[a-z][a-z0-9-]{0,63}$/u.test(readback.step)
  ? ' at step ' + readback.step : ''
const answered = output => Number.isInteger(output?.functionStatus)
  && output.functionStatus >= 100 && output.functionStatus <= 599
  ? '; the function answered HTTP ' + output.functionStatus : ''

function fixtureToken(key) {
  const now = Math.floor(Date.now() / 1000)
  const client = 'reference-coordinator-producer'
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const header = encode({ alg: 'RS256', kid: workflow, typ: 'at+jwt' })
  const claims = encode({
    iss: 'https://coordinator-fixture.reference.test', aud: 'urn:example:reference-coordinator',
    sub: client, client_id: client, scope: 'coordinator:reference', iat: now, exp: now + 120,
    jti: randomUUID(),
  })
  const unsigned = header + '.' + claims
  return unsigned + '.' + sign('sha256', Buffer.from(unsigned), key).toString('base64url')
}

async function json(response, expected, phase) {
  if (response.status !== expected) {
    await response.body?.cancel()
    throw new Error(`Coordinator ${phase} returned HTTP ${response.status}.`)
  }
  const chunks = []
  let bytes = 0
  for await (const chunk of response.body) {
    bytes += chunk.length
    if (bytes > 64 * 1024) throw new Error(`Coordinator ${phase} exceeded 64 KiB.`)
    chunks.push(chunk)
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    throw new Error(`Coordinator ${phase} returned invalid JSON.`)
  }
}

export async function proveCoordinator(key, { fetch = globalThis.fetch, pause = sleep } = {}) {
  const request = (path, method, headers = {}, body) => fetch(new URL(path, service), {
    method, headers, body, redirect: 'error', signal: AbortSignal.timeout(2000),
  })
  let ready
  for (let attempt = 0; attempt < 15; attempt++) {
    const probe = await request('/ready', 'GET').catch(error => {
      if (error instanceof TypeError || error.name === 'TimeoutError') return undefined
      throw error
    })
    if (probe && probe.status !== 503) {
      ready = await json(probe, 200, 'readiness')
      break
    }
    await probe?.body?.cancel()
    await pause(500)
  }
  if (ready?.ready !== true || ready.posture !== 'production'
    || !Array.isArray(ready.developmentSettings) || ready.developmentSettings.length !== 0) {
    throw new Error('Coordinator did not become ready in production posture.')
  }
  const auth = { Authorization: 'Bearer ' + fixtureToken(key) }
  const contract = await json(await request('/v1/workflows/' + workflow, 'GET', auth), 200, 'workflow discovery')
  const { workflowRevision } = contract
  if (contract.workflow !== workflow || !/^sha256:[a-f0-9]{64}$/u.test(workflowRevision)) {
    throw new Error('Coordinator did not discover the expected workflow revision.')
  }
  const start = await json(await request('/v1/runs', 'POST', {
    ...auth, 'Content-Type': 'application/json', 'Idempotency-Key': randomUUID(),
  }, JSON.stringify({ workflow, workflowRevision, input: {} })), 200, 'admission')
  const { runId } = start
  if (start.workflow !== workflow || start.workflowRevision !== workflowRevision
    || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u.test(runId)) {
    throw new Error('Coordinator admitted a different run.')
  }
  const path = '/v1/runs/' + runId
  const refusal = await request(path, 'GET')
  await refusal.body?.cancel()
  if (refusal.status !== 401) throw new Error('Coordinator did not refuse the unauthenticated run read.')

  const deadline = performance.now() + 35_000
  let waiting
  for (let attempt = 0; attempt < 40 && performance.now() < deadline; attempt++) {
    const readback = await json(await request(path, 'GET', auth), 200, 'run read')
    if (readback.runId !== runId || readback.workflow !== workflow || readback.workflowRevision !== workflowRevision) {
      throw new Error('Coordinator returned a different run.')
    }
    if (readback.state === 'finished') {
      if (readback.outcome !== outcome || !exactOutput(readback.output) || readback.uncertain !== false
        || readback.restoreReviewRequired !== false) {
        throw new Error('Coordinator did not return the expected completion' + answered(readback.output) + '.')
      }
      return {
        workflow: readback.workflow,
        workflowRevision: readback.workflowRevision,
        runId: readback.runId,
        state: readback.state,
        outcome: readback.outcome,
        output: readback.output,
        uncertain: readback.uncertain,
        restoreReviewRequired: readback.restoreReviewRequired,
      }
    }
    if (readback.state !== 'running') {
      const state = ['failed', 'cancelled', 'expired', 'attention', 'cancel-requested', 'cancelled-after-effect']
        .includes(readback.state) ? readback.state : 'unknown'
      throw new Error(`Coordinator run reached state ${state}${atStep(readback)}.`)
    }
    waiting = readback
    await pause(1000)
  }
  const waits = atStep(waiting ?? {})
  throw new Error('Coordinator did not finish within the completion deadline' + (waits && '; the run waits' + waits) + '.')
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const key = createPrivateKey(await readFile(process.argv[2]))
    console.log(JSON.stringify(await proveCoordinator(key)))
  } catch (error) {
    const diagnostic = error.message.startsWith('Coordinator ') ? error.message : 'Coordinator proof exchange failed.'
    console.error(diagnostic)
    process.exitCode = 1
  }
}
