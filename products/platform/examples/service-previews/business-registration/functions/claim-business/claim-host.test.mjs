import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { test } from 'node:test'
import { randomUUID } from 'node:crypto'
import { pathToFileURL } from 'node:url'

const bundle = process.env.CLAIM_FUNCTION_BUNDLE
const referenceHost = process.env.CLAIM_REFERENCE_HOST
const issuer = 'https://claimant.example.test'
const recordId = '95fadb45-0176-4623-a5ea-094115934d51'
const proof = 'ABCDEFGHIJ'
const upstreamTrace = 'a'.repeat(32)

// Use the directory from rstack dev export-preview and the installed reference
// host.mjs. The loopback peer answers as Session's product door.
test('generated claim function preserves refusals and deadline outcomes', { skip: !bundle }, async t => {
  assert.ok(referenceHost, 'Set CLAIM_REFERENCE_HOST to the installed reference host.mjs.')
  const { bundleDigest, startHost } = await import(pathToFileURL(referenceHost).href)
  const calls = []
  const logs = t.mock.method(console, 'error', () => {})
  let outcome = 'unknown-record'
  let lateReplyStarted = false
  const response = (res, status, body, code) => {
    res.writeHead(status, { 'content-type': code ? 'application/problem+json' : 'application/json' })
    res.end(JSON.stringify(code ? {
      type: 'https://id.registrystack.org/problems/registry-breg/' + code.replace('.', '/'),
      status, code, title: 'Synthetic refusal', detail: 'upstream-canary', traceId: upstreamTrace,
    } : body))
  }
  const peer = createServer(async (req, res) => {
    if (req.method === 'DELETE' && req.url === '/registry-call-pass') {
      res.writeHead(204).end()
      return
    }
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    calls.push({
      url: req.url, authority: req.headers['registry-function-authority'],
      key: req.headers['idempotency-key'], input: JSON.parse(Buffer.concat(chunks).toString()),
    })
    if (req.url.startsWith('/products/businesses/v1/records/businesses:lookup?')) {
      if (outcome === 'unknown-record') {
        response(res, 404, null, 'lookup.unresolved')
      } else {
        response(res, 200, {
          data: { recordId, revisionId: '1', domainData: {} },
          meta: { datasetId: 'businesses', recordTypeId: 'business', registryId: 'business-register' },
        })
      }
    } else if (req.url.startsWith('/products/businesses/v1/actions/claim-business?')) {
      if (outcome === 'late-write') {
        await sleep(850)
        lateReplyStarted = true
      }
      if (outcome === 'success' || outcome === 'late-write') {
        response(res, 200, { action: 'claim-business', applicationId: recordId, results: {} })
      } else {
        response(res, 412, null, 'precondition.failed')
      }
    } else {
      response(res, 500, null, 'service.unavailable')
    }
  })
  peer.listen(0, '127.0.0.1')
  await once(peer, 'listening')
  t.after(() => new Promise(resolve => {
    peer.close(resolve)
    peer.closeAllConnections()
  }))

  const secretsDir = await mkdtemp(join(tmpdir(), 'claim-host-test-'))
  await writeFile(join(secretsDir, 'claimant-issuer'), issuer, { mode: 0o600 })
  const host = await startHost(bundle, await bundleDigest(bundle), {
    publicOrigin: 'https://app.example.test', pagesPort: 0, functionsPort: 0,
    productsUrl: '127.0.0.1:' + peer.address().port, secretsDir, report: () => {},
  }).catch(async error => {
    await rm(secretsDir, { recursive: true })
    throw error
  })
  t.after(async () => {
    await host.close()
    await rm(secretsDir, { recursive: true })
  })

  const attempt = randomUUID()
  const run = async (subject = 'verified-person', timeout = '2500', signInKind = 'business-claimant') => {
    const start = performance.now()
    const result = await fetch(host.functionsOrigin + '/api/functions/claim-business', {
      method: 'POST',
      headers: {
        'idempotency-key': attempt,
        'registry-call-id': randomUUID().replaceAll('-', ''),
        'registry-call-pass': 'rsp1_abcdefgh_' + 'A'.repeat(43),
        'registry-call-timeout': timeout,
        'registry-call-caller': Buffer.from(JSON.stringify({
          kind: 'person', via: 'page', person: { issuer, subject, signInKind, claims: {} },
        })).toString('base64url'),
      },
      body: JSON.stringify({ registrationNumber: 'BR-001', proof, subject: 'forged' }),
    })
    const body = Buffer.from(await result.arrayBuffer())
    return { status: result.status, body, elapsed: performance.now() - start,
      marker: result.headers.get('registry-function-outcome') }
  }

  assert.equal((await run('staff', '2500', 'registrar')).status, 403)
  assert.equal(calls.length, 0)
  for (const [label, expectedCalls] of [['unknown-record', 1], ['wrong', 2], ['cross-record', 2], ['spent', 2]]) {
    outcome = label
    const before = calls.length
    const { status, body, marker, elapsed } = await run()
    assert.deepEqual([status, body, marker], [422, Buffer.from('{"message":"The business could not be claimed."}'), null])
    assert.ok(elapsed >= 500, 'Refusal arrived before the 500 ms floor.')
    assert.equal(calls.length - before, expectedCalls)
  }

  outcome = 'success'
  for (const subject of ['verified-person', 'verified-person', 'neighbour']) {
    const { status, body } = await run(subject)
    assert.deepEqual([status, JSON.parse(body)], [200, { recordId }])
    const action = calls.at(-1)
    assert.deepEqual(action.input, { input: { businessId: recordId, proof, principal: subject } })
    assert.match(action.key, /^[a-f0-9]{64}$/u)
  }
  assert.equal(calls.at(-5).key, calls.at(-3).key)
  assert.notEqual(calls.at(-3).key, calls.at(-1).key)
  for (const call of calls) {
    assert.equal(call.authority, 'service')
    assert.match(call.url, /\?accessProfile=business-claim-service$/u)
  }

  outcome = 'late-write'
  const late = await run('verified-person', '550')
  assert.equal(late.status, 502)
  assert.equal(lateReplyStarted, false)
  assert.equal(calls.at(-1).input.input.principal, 'verified-person')
  assert.equal(late.marker, 'unknown')
  assert.equal(JSON.parse(late.body).outcomeUnknown, true)
  assert.doesNotMatch(late.body + JSON.stringify(logs.mock.calls.map(call => call.arguments)), /ABCDEFGHIJ|upstream-canary|a{32}/u)
})
