import assert from 'node:assert/strict'
import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import { verifyDelivery } from '@registrystack/client/webhook'
import { mkdtemp, realpath, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { definitionDigest, dhis2Double, exactApproval, exactDocument, key, testMapping } from './doubles.mjs'
import { buildBundle, credential, listen, profile, publisherHost, role, statisticsBreg } from './host.mjs'

async function destination(t) {
  const server = await listen(async (request, response) => {
    const body = await Array.fromAsync(request)
    const answer = await dhis2.fetch(server.origin + request.url, {
      method: request.method, headers: request.headers, body: Buffer.concat(body).toString(),
    })
    response.writeHead(answer.status, { 'content-type': 'application/json' }).end(await answer.text())
  })
  t.after(() => server.close())
  const dhis2 = dhis2Double({ at: server.origin })
  return { server, dhis2 }
}

test('the built publisher reads releases through its service pass and delivers and withdraws in DHIS2', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'dhis2-publisher-host-')))
  t.after(() => rm(root, { recursive: true }))
  const bundle = await buildBundle(root)
  const { manifest } = bundle
  assert.deepEqual(manifest.functionServiceProducts, { 'publish-dhis2': { role, products: ['births'] } })
  assert.deepEqual(manifest.machineFunctions, ['publish-dhis2'])

  const breg = await statisticsBreg()
  t.after(() => breg.close())
  const { server, dhis2 } = await destination(t)
  const dhis2Origin = server.origin

  const { call, logs, module } = await publisherHost(t, breg, dhis2Origin, 'synthetic-token', bundle)

  // The committed mapping pins an https recipient, so the built module refuses the
  // loopback double before any network call.
  breg.publish('2026-03', 1)
  const refused = await call()
  assert.equal(refused.status, 422)
  assert.equal(refused.body.code, 'destination-not-approved')
  assert.deepEqual(breg.calls, [])
  assert.deepEqual(dhis2.requests, [])

  // The same example built with its mapping aimed at the double and the synthetic definition.
  const aimed = await buildBundle(await realpath(await mkdtemp(join(root, 'aimed-'))), testMapping(mapping => mapping, dhis2Origin))
  module.handle = (await import(pathToFileURL(join(aimed.built, 'functions', 'publish-dhis2.mjs')).href)).default.handle

  const delivered = await call()
  assert.equal(delivered.status, 200, JSON.stringify(delivered.body))
  assert.deepEqual(delivered.body, { status: 'complete', periods: [{ period: '2026-03', version: 1, outcome: 'delivered' }] })
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '10')
  // Every BReg read went through the pass door as the release reader.
  assert.ok(breg.calls.length > 0)
  for (const [method, , accessProfile, authorization] of breg.calls) {
    assert.deepEqual([method, accessProfile, authorization], ['GET', profile, credential])
  }
  // The mapped definition is inactive before its replacement has any
  // releases. That alone never removes the delivered March figures.
  breg.publish('2026-02', 1)
  breg.changeDefinition()
  const changed = await call()
  assert.equal(changed.status, 422)
  assert.deepEqual(changed.body, { status: 'attention', code: 'definition-drift', periods: [
    { period: '2026-02', version: 1, outcome: 'delivered' },
  ] })
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '10')
  assert.equal(dhis2.current(key('2026-02', 'north', 'female')), '10')

  // A new release under the replacement definition does not displace
  // the pinned reads. Only the withdrawn version is removed.
  breg.publish('2026-03', 2, { cells: { 'north,female': 30 } })
  breg.withdraw('2026-03', 1)
  const withdrawn = await call()
  assert.equal(withdrawn.status, 422)
  assert.deepEqual(withdrawn.body, { status: 'attention', code: 'definition-drift', periods: [
    { period: '2026-03', version: 1, outcome: 'withdrawn' },
  ] })
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), undefined)
  assert.ok([...dhis2.values].every(([key, row]) => !key.includes('|202603|') || row.deleted))
  assert.equal(dhis2.current(key('2026-02', 'north', 'female')), '10')
  breg.withdraw('2026-02', 1)
  assert.deepEqual((await call()).body, { status: 'attention', code: 'definition-drift',
    periods: [{ period: '2026-02', version: 1, outcome: 'withdrawn' }] })
  assert.equal([...dhis2.values.values()].filter(stored => !stored.deleted).length, 0)
  assert.deepEqual([...new Set(breg.calls.map(([, path]) => path))].sort(), [
    '/v1/statistics/births/releases', '/v1/statistics/births/releases/2026-02', '/v1/statistics/births/releases/2026-02/versions/1',
    '/v1/statistics/births/releases/2026-03', '/v1/statistics/births/releases/2026-03/versions/1', '/v1/statistics/births/releases:definitions',
  ])
  assert.doesNotMatch(JSON.stringify(logs), /synthetic-token/u)
})

test('the restricted bundle uses only the exact reader, never a release fallback', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'restricted-publisher-')))
  t.after(() => rm(root, { recursive: true }))
  const calls = []
  const breg = await listen((request, response) => {
    const url = new URL(request.url, 'http://breg')
    calls.push([request.method, url.pathname, url.searchParams.get('accessProfile'), url.searchParams.get('from'), url.searchParams.get('to')])
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(exactDocument()))
  })
  t.after(() => breg.close())
  const { server, dhis2 } = await destination(t)
  const mapping = testMapping(m => m, server.origin)
  mapping.disclosure = { method: 'restricted-exact' }
  const bundle = await buildBundle(root, mapping, 'exact', exactApproval())
  const wrong = structuredClone(bundle)
  wrong.manifest.functionServiceProducts['publish-dhis2'].role = role
  await assert.rejects(publisherHost(t, breg, server.origin, 'synthetic-token', wrong), assert.AssertionError)
  const { call } = await publisherHost(t, breg, server.origin, 'synthetic-token', bundle)
  assert.equal((await call(undefined, role)).status, 403)
  assert.deepEqual(calls, [])
  assert.equal((await call()).status, 200)
  assert.equal(dhis2.current(key('2026-03', 'north', 'female')), '1')
  assert.deepEqual(calls, [['GET', '/v1/statistics/births:exact', 'births-exact-reader', '2026-03', '2026-03']])
})

test('signed prompts only wake reconciliation, including after a missed or stale event', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'signed-publisher-')))
  t.after(() => rm(root, { recursive: true }))
  const breg = await statisticsBreg()
  t.after(() => breg.close())
  const { server, dhis2 } = await destination(t)
  const bundle = await buildBundle(root, testMapping(m => m, server.origin), 'signed')
  assert.deepEqual(bundle.manifest.preview.webhookFunctions, ['publish-dhis2'])
  assert.deepEqual(bundle.manifest.machineFunctions, ['publish-dhis2'])
  const { call, logs } = await publisherHost(t, breg, server.origin, 'synthetic-token', bundle)
  const currentKey = randomBytes(32)
  const period = '2026-03'
  const cell = key(period, 'north', 'female')
  const notice = (version, transition) => {
    const id = randomUUID()
    const timestamp = String(Math.floor(Date.now() / 1000))
    const body = JSON.stringify({
      id, type: 'release-notice', source: 'urn:registrystack:registry:birth-register:instance:example',
      time: new Date().toISOString(), causation: { root: id, parent: null, hop: 0 },
      dataschema: 'https://id.registrystack.org/contracts/breg/statistical-release-event/v1',
      subject: { releaseReference: 'births/' + period, releaseVersion: version },
      data: { datasetId: 'births', periodCode: period, version, status: 'final', transition, definitionDigest },
    })
    const signature = createHmac('sha256', currentKey).update([id, timestamp, body].join('.')).digest('base64')
    return { body, headers: new Headers({ 'content-type': 'application/json', 'webhook-id': id,
      'webhook-timestamp': timestamp, 'webhook-signature': 'v1,' + signature }) }
  }
  // Use the maintained verifier in place of Session before minting the test pass.
  async function notify({ body, headers }) {
    const event = await verifyDelivery(headers, Buffer.from(body), { currentKey })
    return call({ eventId: event.id, body })
  }
  const first = notice(1, 'published')
  breg.publish(period, 1)
  await assert.rejects(notify({ ...first, body: first.body + ' ' }), { code: 'signature-mismatch' })
  assert.deepEqual(breg.calls, [])
  assert.deepEqual(dhis2.requests, [])
  dhis2.locked.add('202603')
  assert.equal((await notify(first)).status, 503)
  dhis2.locked.clear()
  assert.equal((await notify(first)).status, 204)
  assert.equal((await notify(first)).status, 204)
  assert.equal(dhis2.imports().length, 3)
  assert.equal(dhis2.current(cell), '10')
  // An early withdrawal prompt cannot remove a currently published value.
  const withdrawal = notice(2, 'withdrawn')
  assert.equal((await notify(withdrawal)).status, 204)
  assert.equal(dhis2.current(cell), '10')
  breg.publish(period, 2, { cells: { 'north,female': 35 } })
  assert.equal((await call()).status, 200)
  assert.equal(dhis2.current(cell), '35')
  breg.withdraw(period, 2)
  assert.equal((await notify(withdrawal)).status, 204)
  assert.equal((await notify(first)).status, 204)
  assert.equal(dhis2.current(cell), undefined)
  breg.changeDefinition()
  breg.publish(period, 3)
  assert.equal((await notify(first)).status, 503)
  assert.equal(dhis2.current(cell), undefined)
  assert.ok(breg.calls.every(([, path, grant]) => path.startsWith('/v1/statistics/births/releases') && grant === profile))
  assert.ok(!JSON.stringify(logs).includes(first.body))
})
