import assert from 'node:assert/strict'
import { mkdtemp, realpath, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { dhis2Double, key, testMapping } from './doubles.mjs'
import { buildBundle, credential, listen, profile, publisherHost, role, statisticsBreg } from './host.mjs'

test('the built publisher reads releases through its service pass and delivers and withdraws in DHIS2', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'dhis2-publisher-host-')))
  t.after(() => rm(root, { recursive: true }))
  const { built, manifest } = await buildBundle(root)
  assert.deepEqual(manifest.functionServiceProducts, { 'publish-dhis2': { role, products: ['births'] } })
  assert.deepEqual(manifest.machineFunctions, ['publish-dhis2'])

  const breg = await statisticsBreg()
  t.after(() => breg.close())
  let dhis2Origin
  let dhis2
  const dhis2Server = await listen(async (request, response) => {
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    const answer = await dhis2.fetch(dhis2Origin + request.url, {
      method: request.method, headers: { authorization: request.headers.authorization },
      ...(chunks.length ? { body: Buffer.concat(chunks).toString() } : {}),
    })
    response.writeHead(answer.status, { 'content-type': 'application/json' }).end(await answer.text())
  })
  t.after(() => dhis2Server.close())
  dhis2Origin = dhis2Server.origin
  dhis2 = dhis2Double({ at: dhis2Origin })

  const { call, logs, module } = await publisherHost(t, breg, dhis2Origin, 'synthetic-token', { built, manifest })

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
  assert.deepEqual([...new Set(breg.calls.map(([, path]) => path))].sort(), [
    '/v1/statistics/births/releases', '/v1/statistics/births/releases/2026-03', '/v1/statistics/births/releases/2026-03/versions/1',
  ])

  breg.withdraw('2026-03', 1)
  const withdrawn = await call()
  assert.deepEqual(withdrawn.body, { status: 'complete', periods: [{ period: '2026-03', version: 1, outcome: 'withdrawn' }] })
  assert.equal([...dhis2.values.values()].filter(stored => !stored.deleted).length, 0)
  assert.doesNotMatch(JSON.stringify(logs), /synthetic-token/u)
})
