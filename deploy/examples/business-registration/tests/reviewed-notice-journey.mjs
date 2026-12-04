// Drive the reviewed-notice workflow on a running reference host. People
// sign in through Session with the issuer's own sign-in flow, as a browser
// would, and act through the published gateway; the intake backend acts with
// its machine client in the private namespace. Prints one JSON receipt that
// holds identifiers and outcomes, never a token, password or field value
// beyond the synthetic applicant's.
//
//   reviewed-notice-journey.mjs REFERENCE_CONFIG APP_PORT ISSUER_PORT compose ARGS...
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { request as httpsRequest } from 'node:https'
import { request as httpRequest } from 'node:http'
import { join } from 'node:path'
import { setTimeout as pause } from 'node:timers/promises'

const [config, appPort, issuerPort, ...composeArgs] = process.argv.slice(2)
assert.equal(composeArgs[0], 'compose', 'Pass the Compose command after the ports.')
const origin = 'https://127.0.0.1:8443'
const issuer = 'https://identity.reference.test:9443'
const ca = readFileSync(join(config, 'trust/https-ca.pem'))
const receipt = JSON.parse(readFileSync(join(config, 'thunderid/identity-receipt.json'), 'utf8'))
const password = name => readFileSync(join(config, 'people', name), 'utf8')
const applicant = { name: 'Amina Example', email: 'amina@example.invalid', amount: 1200 }

// One HTTPS exchange with the logical origin or issuer, connected to its
// published loopback port. Redirects are returned, never followed.
function exchange(url, { method = 'GET', headers = {}, body } = {}) {
  const target = new URL(url)
  const port = target.origin === origin ? appPort : target.origin === issuer ? issuerPort : undefined
  assert.ok(port, 'Only the reference origin and issuer are reachable.')
  return new Promise((resolve, reject) => {
    const outgoing = httpsRequest({
      host: '127.0.0.1', port, servername: target.hostname === '127.0.0.1' ? undefined : target.hostname,
      method, path: target.pathname + target.search, ca, minVersion: 'TLSv1.2',
      headers: { Host: target.host, ...headers }, timeout: 15_000,
      checkServerIdentity: (_host, certificate) => {
        const names = certificate.subjectaltname ?? ''
        const expected = target.hostname === '127.0.0.1' ? 'IP Address:127.0.0.1' : 'DNS:' + target.hostname
        return names.split(', ').includes(expected) ? undefined : new Error('Unexpected server certificate.')
      },
    }, response => {
      const chunks = []
      response.on('data', chunk => chunks.push(chunk))
      response.on('end', () => resolve({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks) }))
    })
    outgoing.on('timeout', () => outgoing.destroy(new Error('timeout')))
    outgoing.on('error', reject)
    outgoing.end(body)
  })
}

const json = response => JSON.parse(response.body.toString('utf8'))

class Browser {
  cookies = new Map()

  remember(response) {
    for (const line of response.headers['set-cookie'] ?? []) {
      const [pair] = line.split(';')
      const at = pair.indexOf('=')
      const name = pair.slice(0, at).trim()
      const value = pair.slice(at + 1).trim()
      if (value) this.cookies.set(name, value)
      else this.cookies.delete(name)
    }
  }

  cookieHeader() {
    return [...this.cookies].map(([name, value]) => name + '=' + value).join('; ')
  }

  async app(path, { method = 'GET', body, headers = {} } = {}) {
    const write = method !== 'GET' && method !== 'HEAD'
    const response = await exchange(origin + path, {
      method,
      headers: {
        ...(this.cookies.size ? { Cookie: this.cookieHeader() } : {}),
        'Registry-Client': 'page', Accept: 'application/json',
        ...(write ? { Origin: origin } : {}),
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    this.remember(response)
    return response
  }

  // Session sends the browser to the issuer once per audience of the sign-in.
  // Each hop answers the issuer's sign-in flow with the person's password.
  async signIn(page, username, secret) {
    let response = await exchange(origin + '/session/sign-in?return=' + encodeURIComponent(page))
    this.remember(response)
    for (let hop = 0; hop < 4; hop++) {
      assert.ok([302, 303].includes(response.status), 'Session sign-in should redirect, got HTTP ' + response.status)
      const authorize = new URL(response.headers.location, origin)
      assert.equal(authorize.origin + authorize.pathname, issuer + '/oauth2/authorize')
      const gate = await exchange(authorize.href)
      assert.equal(gate.status, 302, 'The issuer should send the person to its sign-in page.')
      const gateUrl = new URL(gate.headers.location, issuer)
      const authId = gateUrl.searchParams.get('authId')
      const executionId = gateUrl.searchParams.get('executionId')
      assert.ok(authId && executionId, 'The issuer sign-in page needs its flow identifiers.')
      const flow = async payload => exchange(issuer + '/flow/execute', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
      })
      const first = json(await flow({ executionId }))
      const action = first.data?.actions?.find(item => item.nextNode === 'credentials_auth')?.ref
      assert.ok(action, 'The issuer offered no password sign-in.')
      const submit = { executionId: first.executionId, action, inputs: { username, password: secret } }
      if (first.challengeToken) submit.challengeToken = first.challengeToken
      const done = json(await flow(submit))
      assert.equal(done.flowStatus, 'COMPLETE', 'The issuer refused the synthetic person.')
      const callback = await exchange(issuer + '/oauth2/auth/callback', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ authId, assertion: done.assertion }),
      })
      assert.equal(callback.status, 200, 'The issuer refused the sign-in assertion.')
      const back = new URL(json(callback).redirect_uri)
      assert.equal(back.origin + back.pathname, origin + '/session/callback')
      response = await this.app(back.pathname + back.search, { headers: { Accept: 'text/html' } })
      if (response.status === 200) {
        assert.ok(this.cookies.has('__Host-registry-session'), 'Session set no session cookie.')
        return
      }
    }
    assert.fail('Session did not finish the sign-in.')
  }
}

function compose(...args) {
  const result = spawnSync('docker', [...composeArgs, ...args], { encoding: 'utf8', maxBuffer: 1 << 20 })
  if (result.status !== 0) {
    throw new Error('Compose command failed: ' + args.slice(0, 4).join(' ') + '\n' + result.stderr.slice(-2000))
  }
  return result.stdout
}
// Run one Node script in the products' namespace, in the image and as the
// user the desk runs with, read-only and with no capabilities.
function inProducts(script) {
  const products = compose('ps', '-q', 'upstreams').trim()
  assert.match(products, /^[0-9a-f]{12,64}$/, 'The products namespace is not running.')
  const desk = JSON.parse(compose('config', '--format', 'json')).services.desk
  const result = spawnSync('docker', ['run', '--rm', '--pull', 'never', '--network', `container:${products}`,
    '--user', desk.user, '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
    desk.image, 'node', '--input-type=module', '-e', script], { encoding: 'utf8', maxBuffer: 1 << 20 })
  if (result.status !== 0) throw new Error('The products namespace probe failed.\n' + result.stderr.slice(-2000))
  return result.stdout
}
const intake = (...args) => JSON.parse(compose('run', '-T', '--rm', '--no-deps', 'intake', ...args).trim().split('\n').at(-1))

async function status(runId, until, seconds) {
  const deadline = Date.now() + seconds * 1000
  for (;;) {
    const run = intake('status', runId)
    if (until(run)) return run
    assert.ok(Date.now() < deadline, 'The run did not reach the expected state: ' + JSON.stringify({ state: run.state, step: run.step, failureCode: run.failureCode, failurePath: run.failurePath }))
    await pause(2000)
  }
}

const proof = { checks: [] }
const check = (name, detail = {}) => proof.checks.push({ name, ...detail })
const bootstrapUser = id => {
  const user = receipt.users[id]
  assert.equal(user?.kind, 'user')
  return { issuer: receipt.issuer, subject: user.sub }
}

// Strictness first: the published app port speaks only TLS.
const plain = await new Promise(resolve => {
  const outgoing = httpRequest({ host: '127.0.0.1', port: appPort, path: '/session/me', timeout: 5000 }, response => {
    response.resume()
    resolve(response.statusCode)
  })
  outgoing.on('timeout', () => outgoing.destroy(new Error('timeout')))
  outgoing.on('error', () => resolve('refused'))
  outgoing.end()
})
assert.equal(plain, 'refused', 'Plain HTTP reached an HTTP listener on the app port.')
check('plain-http-refused')
const anonymous = await new Browser().app('/casework/v1/review-tasks?queue=applications&accessProfile=staff')
assert.equal(anonymous.status, 401)
assert.equal(json(anonymous).code, 'session.expired')
check('anonymous-module-call-refused', { status: 401 })

// The administrator staffs the queue through the gateway.
const administrator = new Browser()
await administrator.signIn('/admin/', 'reference-review-admin', password('REVIEW_ADMIN_PASSWORD'))
const directory = await administrator.app('/casework/v1/directory?accessProfile=administrator')
assert.equal(directory.status, 200, 'The administrator could not read the directory.')
const staffed = await administrator.app('/casework/v1/directory/bootstrap?accessProfile=administrator', {
  method: 'POST', headers: { 'If-Match': `"${json(directory).revision}"`, 'Idempotency-Key': randomUUID() },
  body: { teamId: 'reviewers', queueId: 'applications', supervisors: [], staff: [bootstrapUser('reference-reviewer')] },
})
assert.ok(staffed.status >= 200 && staffed.status < 300, 'Directory bootstrap answered HTTP ' + staffed.status)
check('administrator-staffed-queue', { status: staffed.status })

// The intake backend files the application and starts its run.
const started = intake('start', applicant.name, applicant.email, String(applicant.amount))
proof.applicationId = started.applicationId
proof.runId = started.runId
const waiting = await status(started.runId, run => run.step === 'await-review', 90)
assert.equal(waiting.state, 'running')
check('run-waits-for-review', { step: waiting.step })

// The reviewer signs in, reads, claims and approves through the gateway.
const reviewer = new Browser()
await reviewer.signIn('/review/', 'reference-reviewer', password('REVIEWER_PASSWORD'))
const refused = await reviewer.app('/casework/v1/directory?accessProfile=administrator')
assert.equal(refused.status, 403, 'Casework let a reviewer act as administrator.')
check('reviewer-refused-administrator-route', { status: refused.status })
const record = await reviewer.app(`/registry/applications/v1/records/applications/${started.applicationId}?accessProfile=application-reviewer`)
assert.equal(record.status, 200, 'The reviewer could not read the application.')
const facts = json(record).data.domainData
assert.equal(facts.applicantName, applicant.name)
assert.ok(!('email' in facts), 'BReg disclosed the address to the reviewer.')
check('reviewer-reads-application-without-address')

let task
for (const deadline = Date.now() + 30_000; !task; await pause(1000)) {
  const listed = await reviewer.app('/casework/v1/review-tasks?queue=applications&accessProfile=staff')
  assert.equal(listed.status, 200, 'The reviewer could not list the queue.')
  task = json(listed).items.find(item => item.state === 'open')
  assert.ok(task || Date.now() < deadline, 'No open review task reached the queue.')
}
const context = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/context?accessProfile=staff`)
assert.equal(context.status, 200)
assert.deepEqual(json(context).context.snapshot,
  { applicantName: applicant.name, benefitProgram: 'housing-support', requestedAmount: applicant.amount })
const claim = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/claim?accessProfile=staff`, {
  method: 'POST', headers: { 'If-Match': `"${task.revision}"`, 'Idempotency-Key': randomUUID() },
})
assert.ok(claim.status >= 200 && claim.status < 300, 'Claim answered HTTP ' + claim.status)
const current = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}?accessProfile=staff`)
assert.equal(current.status, 200)
const decided = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/decisions?accessProfile=staff`, {
  method: 'POST', headers: { 'If-Match': `"${json(current).revision}"`, 'Idempotency-Key': randomUUID() },
  body: { decision: { type: 'approve', outcome: 'approved' } },
})
assert.equal(decided.status, 204, 'The decision answered HTTP ' + decided.status)
proof.taskId = task.taskId
check('reviewer-approved-through-gateway')

// Casework's completion wakes the run; it rereads BReg and asks Messaging.
const finished = await status(started.runId, run => run.state !== 'running', 120)
assert.equal(finished.state, 'finished')
assert.equal(finished.outcome, 'notice-accepted')
proof.messageId = finished.output.messageId
proof.resultId = finished.output.resultId
check('run-finished-notice-accepted')

// The mail sink listens on the products' loopback, so a test-only probe joins
// that namespace for one read; no recipe service outside it can reach the sink.
const mailbox = JSON.parse(inProducts(`
  const response = await fetch('http://127.0.0.1:8025/api/v1/messages', { signal: AbortSignal.timeout(5000) })
  const { messages } = await response.json()
  console.log(JSON.stringify(messages.map(item => ({ to: item.To.map(to => to.Address), subject: item.Subject }))))
`).trim())
assert.deepEqual(mailbox, [{ to: [applicant.email], subject: 'Application approved' }])
check('one-notice-delivered-to-the-address-on-record')

console.log(JSON.stringify(proof, null, 2))
