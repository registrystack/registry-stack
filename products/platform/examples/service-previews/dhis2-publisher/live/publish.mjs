// Run explicitly. The offline test glob never starts containers.
import assert from 'node:assert/strict'
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { definitionDigest, exactApproval, exactDocument, ids, user } from '../functions/publish-dhis2/doubles.mjs'
import { buildBundle, listen, publisherHost, statisticsBreg } from '../functions/publish-dhis2/host.mjs'
import { target } from './containers.mjs'
import { seed } from './seed.mjs'

function observerUrl(requestTarget, origin, restricted) {
  const [pathname] = requestTarget.split('?', 1)
  const dataSet = restricted ? ids.exactDataSet : ids.dataSet
  const paths = ['/api/dataValueSets', '/api/me', '/api/system/info', '/api/dataSets/' + dataSet]
  const path = paths.find(candidate => candidate === pathname)
  assert.ok(path, 'Unexpected DHIS2 request path')
  const url = new URL(path, origin)
  url.search = requestTarget.slice(pathname.length)
  return url
}

test('machine delivery to an empty DHIS2 with separate publisher and clerk accounts', async t => {
  const origin = 'http://127.0.0.1'
  const releasePath = '/api/dataSets/' + ids.dataSet
  assert.throws(() => observerUrl('/api/./me', origin, false), assert.AssertionError)
  assert.equal(observerUrl(releasePath, origin, false).pathname, releasePath)
  assert.throws(() => observerUrl(releasePath, origin, true), assert.AssertionError)
  const server = await target(t)
  const fixture = await seed(server.origin)
  const { mapping, token, other, read, edit } = fixture
  const exact = JSON.parse(await readFile(new URL('../restricted/mapping.json', import.meta.url), 'utf8'))
  assert.equal(mapping.recipient.dataSet, ids.dataSet)
  assert.equal(exact.recipient.dataSet, ids.exactDataSet)
  exact.source.definitionDigest = definitionDigest
  const breg = await statisticsBreg()
  t.after(() => breg.close())
  const root = await realpath(await mkdtemp(join(tmpdir(), 'dhis2-live-')))
  t.after(() => rm(root, { recursive: true }))

  // Observe the built function at the HTTP boundary. Faults affect delivery
  // or access only. Every import and summary comes from the real server.
  const posts = []
  let fault
  let failed
  const observer = await listen(async (request, response) => {
    try {
      const restricted = request.headers.authorization === 'ApiToken ' + fixture.exactToken
      const destination = restricted ? exact : mapping
      const credential = restricted ? fixture.exactToken : token
      const url = observerUrl(request.url, server.origin, restricted)
      assert.ok(url.origin === server.origin && request.headers.authorization === 'ApiToken ' + credential)
      if (url.pathname === '/api/dataValueSets' && request.method === 'GET') {
        assert.equal(url.searchParams.get('dataSet'), destination.recipient.dataSet)
      }
      const chunks = []
      for await (const chunk of request) chunks.push(chunk)
      const body = chunks.length ? Buffer.concat(chunks).toString() : undefined
      assert.ok(!/birthDate|recordId|Bearer |87365|71943|85413/u.test(request.url))
      const real = request.method === 'POST' && url.searchParams.get('dryRun') === 'false'
      assert.equal(request.method, body ? 'POST' : 'GET')
      if (body) {
        assert.equal(url.pathname, '/api/dataValueSets')
        assert.ok(!/birthDate|recordId|Bearer |71943|85413/u.test(body))
        const { dataSet, dataValues, ...extra } = JSON.parse(body)
        assert.equal(dataSet, destination.recipient.dataSet)
        assert.deepEqual(Object.keys(extra), [])
        for (const row of dataValues) {
          assert.ok(Object.keys(row).every(key => ['period', 'dataElement', 'orgUnit', 'categoryOptionCombo', 'attributeOptionCombo', 'value'].includes(key)))
          assert.ok(row.dataElement === destination.tables[0].dataElement && /^20260[1-5]$/u.test(row.period)
            && Object.values(mapping.orgUnits).includes(row.orgUnit) && [ids.female, ids.male].includes(row.categoryOptionCombo)
            && row.attributeOptionCombo === mapping.recipient.attributeOptionCombo)
        }
        if (!restricted) posts.push({ real, count: dataValues.length, strategy: url.searchParams.get('importStrategy') })
      }
      if (fault === 'offline') return response.destroy()
      if (real && fault === 'partial') await fixture.restrict(true)
      const send = fetch(url, {
        method: request.method, body, redirect: 'error',
        headers: { authorization: 'ApiToken ' + credential, accept: 'application/json', 'content-type': 'application/json' },
      })
      // Concurrent with the upsert, another writer edits the cell that
      // the pending second import would otherwise remove.
      if (real && fault === 'edit') await edit('202605', ids.element, ids.south, ids.male, '71943')
      const answer = await send
      const bytes = await answer.text()
      if (real && url.searchParams.get('importStrategy') === 'DELETE') {
        const message = JSON.parse(bytes)
        assert.equal((message.response ?? message).importCount.deleted, posts.at(-1).count)
      }
      if (real && fault === 'partial') {
        const message = JSON.parse(bytes)
        const summary = message.response ?? message
        assert.ok(summary.conflicts.some(conflict => conflict.errorCode === 'E7613'))
        assert.equal(summary.importCount.imported, 3)
        assert.equal(summary.importCount.ignored, 3)
        t.diagnostic('Partial import returned HTTP ' + answer.status)
      }
      if (real && fault === 'crash') {
        fault = 'offline'
        return response.destroy()
      }
      response.writeHead(answer.status, { 'content-type': 'application/json' }).end(bytes)
    } catch (error) {
      failed = error
      response.destroy()
    }
  })
  t.after(() => observer.close())
  mapping.recipient.origin = observer.origin
  const host = await publisherHost(t, breg, observer.origin, token, await buildBundle(root, mapping))
  const summaries = []
  async function run(status, outcome) {
    const result = await host.call()
    if (failed) throw failed
    summaries.push(result.body)
    assert.equal(result.status, status, result.body.code ?? result.body.periods?.[0]?.code)
    if (outcome) assert.ok(result.body.periods.some(p => (p.code ?? p.outcome) === outcome), outcome)
  }
  const writes = () => posts.filter(post => post.real).length
  const active = async period => (await read(period)).filter(row => !row.deleted && row.dataElement === ids.element)
  const cell = (rows, unit, combo) => rows.find(row => row.orgUnit === unit && row.categoryOptionCombo === combo && row.dataElement === ids.element)
  await edit('202603', other, ids.north, ids.male, '85413')
  const unrelated = (await read('202603')).filter(row => row.dataElement === other)
  assert.equal(unrelated.length, 1)

  // A distinct data set and account receive a cell of one. The ordinary
  // machine role cannot start this read, even with the correct target token.
  exact.recipient.origin = observer.origin
  const exactRoot = await mkdtemp(join(root, 'restricted-'))
  const exactBundle = await buildBundle(exactRoot, exact, 'exact', exactApproval())
  let exactReads = 0
  const source = await listen((request, response) => {
    const url = new URL(request.url, 'http://breg')
    if (url.pathname !== '/v1/statistics/births:exact' || url.searchParams.get('accessProfile') !== 'births-exact-reader') {
      return response.writeHead(403).end()
    }
    exactReads++
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(exactDocument()))
  })
  t.after(() => source.close())
  const restricted = await publisherHost(t, source, observer.origin, fixture.exactToken, exactBundle)
  assert.equal((await restricted.call(undefined, 'dhis2-publisher')).status, 403)
  assert.equal(exactReads, 0)
  const result = await restricted.call()
  if (failed) throw failed
  summaries.push(result.body)
  assert.equal(result.status, 200)
  assert.equal(exactReads, 1)
  const exactRows = await read('202603', ids.exactDataSet)
  assert.equal(exactRows.length, 6)
  assert.ok(exactRows.some(row => row.dataElement === exact.tables[0].dataElement && row.orgUnit === ids.north
    && row.categoryOptionCombo === ids.female && row.value === '1' && row.storedBy === 'restricted-importer'))

  breg.publish('2026-03', 1, { cells: { 'north,female': 0, 'south,male': 87365 } })
  await run(200, 'delivered')
  const march = await active('202603')
  assert.equal(march.length, 6)
  assert.ok(march.every(row => row.storedBy === user))
  assert.ok(cell(march, ids.north, ids.female)?.value === '0')
  assert.ok(cell(march, ids.south, ids.male)?.value === '87365')
  await run(200)
  assert.equal(writes(), 1)

  breg.publish('2026-03', 2, { cells: { 'north,female': 20, 'south,male': 'suppressed' } })
  await run(200, 'corrected')
  const corrected = await read('202603')
  assert.ok(cell(corrected, ids.north, ids.female)?.value === '20')
  assert.ok(cell(corrected, ids.south, ids.male)?.deleted)
  assert.ok(cell(corrected, ids.south, ids.male)?.value === null)
  assert.deepEqual(posts.at(-1), { real: true, count: 1, strategy: 'DELETE' })
  breg.withdraw('2026-03', 2)
  await run(200, 'withdrawn')
  await run(200, 'older-than-delivered')
  assert.equal(writes(), 4)
  assert.equal((await active('202603')).length, 0)
  assert.equal((await read('202603')).filter(row => row.deleted).length, 6)

  breg.publish('2026-04', 1)
  fault = 'crash'
  await run(502)
  fault = undefined
  assert.equal((await active('202604')).length, 6)
  await run(200, 'confirmed')
  assert.equal(writes(), 5)

  breg.publish('2026-05', 1)
  fault = 'partial'
  await run(422, 'import-refused')
  fault = undefined
  assert.ok(summaries.at(-1).periods.some(entry => entry.codes?.includes('E7613')))
  assert.equal((await active('202605')).length, 3)
  await fixture.restrict(false)
  await run(200, 'delivered')
  assert.equal(posts.at(-1).count, 3)
  assert.equal((await active('202605')).length, 6)

  breg.publish('2026-05', 2, { cells: { 'north,female': 20, 'south,male': 'suppressed' } })
  fault = 'edit'
  await run(422, 'ownership-uncertain')
  fault = undefined
  await run(422, 'ownership-uncertain')
  const may = await active('202605')
  assert.ok(cell(may, ids.south, ids.male)?.value === '71943' && cell(may, ids.south, ids.male)?.storedBy === 'data-clerk')
  assert.ok(cell(may, ids.north, ids.female)?.value === '20')
  assert.equal(writes(), 8)

  await fixture.lock()
  breg.publish('2026-01', 1)
  await run(422, 'dry-run-refused')
  assert.ok(summaries.at(-1).periods.some(entry => entry.period === '2026-01' && entry.codes?.includes('E7640')))
  assert.equal(writes(), 8)
  assert.equal((await active('202601')).length, 0)
  const preserved = (await read('202603')).filter(row => row.dataElement === other)
  assert.ok(JSON.stringify(preserved) === JSON.stringify(unrelated))
  assert.ok(breg.calls.every(([method, path, profile]) => method === 'GET' && path.startsWith('/v1/statistics/births/releases')
    && profile === 'births-release-reader'))
  assert.ok(JSON.stringify(exactRows) === JSON.stringify(await read('202603', ids.exactDataSet)))
  const output = JSON.stringify([host.logs, summaries, restricted.logs]) + server.logs()
  for (const canary of [token, fixture.exactToken, 'birthDate', 'Bearer service.']) {
    assert.ok(!output.includes(canary), 'sensitive output')
  }
  assert.ok(!/\b(?:87365|71943|85413)\b/u.test(output), 'statistical value in output')
})
