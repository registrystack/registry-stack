import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { format, isDeepStrictEqual } from 'node:util'

const bundle = process.env.INVITATION_FUNCTION_BUNDLE
const referenceHost = process.env.INVITATION_REFERENCE_HOST
const party = randomUUID()
const invitation = randomUUID()
const mandateUntil = '2099-01-01T00:00:00Z'
const issuedBy = 'synthetic-registrar'
const holder = 'synthetic-resident'
const delegate = 'synthetic-delegate'
const issue = '/products/people/v1/actions/issue-delegation-invitation?accessProfile=registrar'
const lookup = '/products/people/v1/records/delegation-invitations:lookup?accessProfile=delegation-redeemer'
const account = '/products/people/v1/records/person-accounts:lookup?accessProfile=delegation-redeemer'
const redeem = '/products/people/v1/actions/redeem-delegation-invitation?accessProfile=delegation-redeemer'

function page(subject, signInKind = 'citizen') {
  return { kind: 'person', via: 'page', person: { issuer: 'https://identity.example.test', subject, signInKind, claims: {} } }
}

function digest(code) {
  return createHash('sha256').update(code.replaceAll('-', '')).digest('hex')
}

// The installed reference host runs the export-preview bundle. The generated
// clients validate the replies from a loopback stand-in for Session's product door.
test('generated invitation functions bind the code and both authorities to the verified callers', {
  skip: !bundle && 'Set INVITATION_FUNCTION_BUNDLE to the exported preview directory.',
}, async t => {
  assert.ok(referenceHost, 'Set INVITATION_REFERENCE_HOST to the installed reference host.mjs.')
  const { bundleDigest, startHost } = await import(pathToFileURL(referenceHost).href)
  const logs = []
  for (const method of ['log', 'info', 'debug', 'warn', 'error']) {
    t.mock.method(console, method, (...args) => logs.push(format(...args)))
  }
  const calls = []
  const expired = 'AB27'.repeat(4)
  const unknown = 'CD45'.repeat(4)
  const expiredInvitation = randomUUID()
  const invitations = new Map([[digest(expired), expiredInvitation]])
  const peer = createServer(async (req, res) => {
    if (req.method === 'DELETE' && req.url === '/registry-call-pass') {
      res.writeHead(204).end()
      return
    }
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const body = JSON.parse(Buffer.concat(chunks).toString())
    calls.push({ method: req.method, url: req.url, authority: req.headers['registry-function-authority'], body })
    const reply = data => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(data))
    const problem = (status, code) => res.writeHead(status, { 'content-type': 'application/problem+json' }).end(JSON.stringify({
      type: 'https://id.registrystack.org/problems/registry-breg/' + code.replace('.', '/'),
      status, code, title: 'Synthetic refusal', detail: 'Synthetic refusal', traceId: 'a'.repeat(32),
    }))
    const record = (recordTypeId, recordId, domainData) => reply({
      data: { recordId, revisionId: '1', domainData },
      meta: { registryId: 'delegate-invitation', datasetId: 'people', recordTypeId },
    })
    if (req.url === issue) {
      invitations.set(body.input.codeDigest, invitation)
      reply({
        action: 'issue-delegation-invitation', applicationId: randomUUID(),
        results: { invitation: { recordType: 'delegation-invitation', recordId: invitation, revision: 1 } },
      })
    } else if (req.url === lookup) {
      const id = invitations.get(body.values.codeDigest)
      if (id) record('delegation-invitation', id, { party, issuedBy, mandateUntil })
      else problem(404, 'lookup.unresolved')
    } else if (req.url === account) {
      if (body.values.principal === holder) record('person-account', randomUUID(), {})
      else problem(404, 'lookup.unresolved')
    } else if (req.url === redeem) {
      if (body.input.invitation === expiredInvitation) return problem(412, 'precondition.failed')
      invitations.delete(body.input.codeDigest)
      reply({
        action: 'redeem-delegation-invitation', applicationId: randomUUID(),
        results: { delegation: { recordType: 'delegation', recordId: randomUUID(), revision: 1 } },
      })
    } else {
      problem(500, 'service.unavailable')
    }
  })
  peer.listen(0, '127.0.0.1')
  await once(peer, 'listening')
  t.after(() => new Promise(resolve => {
    peer.close(resolve)
    peer.closeAllConnections()
  }))
  const host = await startHost(bundle, await bundleDigest(bundle), {
    publicOrigin: 'https://app.example.test', pagesPort: 0, functionsPort: 0,
    productsUrl: '127.0.0.1:' + peer.address().port,
  })
  t.after(() => host.close())

  const run = async (name, caller, input) => {
    calls.length = 0
    const start = performance.now()
    const result = await fetch(host.functionsOrigin + '/api/functions/' + name, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'idempotency-key': randomUUID(),
        'registry-call-id': randomUUID().replaceAll('-', ''),
        'registry-call-pass': 'rsp1_abcdefgh_' + 'A'.repeat(43),
        'registry-call-timeout': '2500',
        'registry-call-caller': Buffer.from(JSON.stringify(caller)).toString('base64url'),
      },
      body: JSON.stringify(input),
    })
    const body = Buffer.from(await result.arrayBuffer())
    return { status: result.status, body, elapsed: performance.now() - start }
  }
  const issued = await run('issue-invitation', page(issuedBy, 'registrar'), {
    accessProfile: 'registrar', party, mandateUntil, issuedBy: 'forged',
  })
  assert.equal(issued.status, 200)
  const { code } = JSON.parse(issued.body)
  assert.ok(/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$/u.test(code))
  // Boolean comparisons keep codes and request bodies out of failure output.
  assert.ok(isDeepStrictEqual(calls, [{
    method: 'POST', url: issue, authority: 'caller',
    body: { input: { party, issuedBy, validDays: 7, mandateUntil, codeDigest: digest(code) } },
  }]))

  for (const caller of [page(delegate, 'other'), { kind: 'service', via: 'machine', role: null, clientId: 'machine' }]) {
    assert.equal((await run('redeem-invitation', caller, { code })).status, 403)
    assert.equal(calls.length, 0)
  }
  const service = (url, body) => ({ method: 'POST', url, authority: 'service', body })
  for (const [label, subject, presented, count] of [
    ['issuer', issuedBy, code, 1],
    ['account holder', holder, code, 2],
    ['unknown', delegate, unknown, 1],
    ['expired', delegate, expired, 3],
    ['success', delegate, code, 3],
    ['consumed', delegate, code, 1],
  ]) {
    const { status, body, elapsed } = await run('redeem-invitation', page(subject), {
      code: presented.toLowerCase(), principal: 'forged', party: 'forged', invitation: 'forged',
    })
    const codeDigest = digest(presented)
    const expected = [
      service(lookup, { selector: 'code-digest', values: { codeDigest } }),
      service(account, { selector: 'by-person-and-principal', values: { person: party, principal: subject } }),
      service(redeem, { input: {
        invitation: label === 'expired' ? expiredInvitation : invitation, codeDigest, party, principal: subject, mandateUntil,
      } }),
    ]
    assert.ok(isDeepStrictEqual(calls, expected.slice(0, count)), label)
    if (label === 'success') {
      assert.equal(status, 200)
      assert.ok(isDeepStrictEqual(JSON.parse(body), { party }))
    } else {
      assert.equal(status, 422, label)
      assert.ok(body.equals(Buffer.from('{"message":"The code could not be used."}')), label)
      assert.ok(elapsed >= 500, label + ' refusal arrived before the 500 ms floor.')
    }
  }
  const logged = logs.join('\n').toUpperCase().replaceAll(/[ -]/gu, '')
  for (const value of [code, unknown, expired]) assert.ok(!logged.includes(value.replaceAll('-', '')))
})
