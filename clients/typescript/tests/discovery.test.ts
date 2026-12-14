import assert from 'node:assert/strict'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { RegistryError, Transport } from '../core.ts'
import { Client } from '../generated/discovery.ts'

test('Discovery calls the public index without credentials and repeats query values', async () => {
  const revision = 'sha256:' + 'a'.repeat(64)
  const query = { recordId: ['one', 'two'] }
  const body = { requirementId: 'urn:example:requirement' }
  const client = new Client(new Transport({
    baseUrl: 'https://directory.example',
    fetch: async (url, init) => {
      const address = new URL(String(url))
      assert.equal(new Headers(init?.headers).has('authorization'), false)
      assert.equal(init?.credentials, 'omit')
      switch (address.pathname) {
        case '/v1/services':
          assert.deepEqual(address.searchParams.getAll('recordId'), query.recordId)
          return Response.json({ catalogRevision: revision, items: [] })
        case '/v1/evidence-types/resolve':
          assert.deepEqual(JSON.parse(String(init?.body)), body)
          return Response.json({ ...body, mappingRevision: revision, alternatives: [] })
        case '/health': return Response.json({ status: 'ok' })
        case '/ready': return Response.json({ status: 'ready', posture: 'development', developmentSettings: [] })
        case '/openapi.json': return Response.json({ openapi: '3.1.0', info: { title: 'Registry Discovery', version: 'v1alpha1' }, paths: {} },
          { headers: { 'content-type': 'application/vnd.oai.openapi+json;version=3.1' } })
        default: assert.fail('Unexpected route ' + address.pathname)
      }
    },
  }))
  assert.deepEqual((await client.call('getV1Services', { query })).data.items, [])
  assert.deepEqual((await client.call('postV1EvidenceTypesResolve', { body })).data.alternatives, [])
  assert.equal((await client.call('getHealth')).data.status, 'ok')
  assert.equal((await client.call('getReady')).data.status, 'ready')
  assert.equal((await client.call('getOpenapiJson')).data.openapi, '3.1.0')
})

test('public browsing binds operations to one record and sends no credentials', async () => {
  const revision = 'sha256:' + 'b'.repeat(64)
  const common = { catalogRevision: revision, builtAt: '2026-12-01T00:00:00Z' }
  const participant = {
    originId: 'civil', sourceKind: 'dcat' as const, publisher: 'Civil registry',
    originUrl: 'https://civil.example/catalog.jsonld', originContentDigest: revision,
    originFetchedAt: common.builtAt,
  }
  const record = { recordId: 'births', serviceId: 'urn:example:births', originContentDigest: revision }
  const operation = { operationId: 'lookupBirths', method: 'POST', path: '/v1/births' }
  const anonymousOperation = { method: 'GET', path: '/v1/births/health' }
  const client = new Client(new Transport({
    baseUrl: 'https://directory.example',
    token: () => assert.fail('Public metadata must never request a token'),
    fetch: async (url, init) => {
      const address = new URL(String(url))
      assert.equal(new Headers(init?.headers).has('authorization'), false)
      assert.equal(init?.credentials, 'omit')
      switch (address.pathname) {
        case '/v1/participants':
          assert.deepEqual(address.searchParams.getAll('originId'), ['civil', 'health'])
          return Response.json({ ...common, items: [{ ...participant, serviceCount: 1, datasetCount: 0 }] })
        case '/v1/catalog':
          assert.equal(address.searchParams.get('originId'), participant.originId)
          return Response.json({ ...common, items: [{
            ...participant, ...record, serviceKind: 'data-service', title: 'Births',
            conformsTo: [], endpointUrl: 'https://civil.example/api',
          }] })
        case '/v1/catalog.jsonld':
          assert.equal(address.searchParams.get('originId'), participant.originId)
          return Response.json({
            '@context': { dcat: 'http://www.w3.org/ns/dcat#' },
            '@graph': [{
              '@type': 'dcat:Catalog',
              'dcat:version': revision,
              'dcat:record': [],
            }],
          }, { headers: { 'content-type': 'application/ld+json' } })
        case '/v1/operations':
          assert.deepEqual([...address.searchParams], [['recordId', record.recordId]])
          return Response.json({
            ...common, ...record,
            contractUrl: 'https://civil.example/openapi.json',
            openapiDigest: revision,
            items: [operation, anonymousOperation],
          })
        default: assert.fail('Unexpected route ' + address.pathname)
      }
    },
  }))
  const people = await client.call('getV1Participants', { query: { originId: ['civil', 'health'] } })
  const originId = people.data.items[0]!.originId
  assert.equal(people.data.items[0]!.participantId, undefined)
  const catalog = await client.call('getV1Catalog', { query: { originId: [originId] } })
  const recordId = catalog.data.items[0]!.recordId
  const result = await client.call('getV1Operations', { query: { recordId } })
  assert.deepEqual(result.data.items, [operation, anonymousOperation])
  assert.equal(result.data.catalogRevision, catalog.data.catalogRevision)
  const dcat = await client.call('getV1CatalogJsonld', { query: { originId: [participant.originId] } })
  assert.equal(dcat.data['@graph'][0]!['dcat:version'], catalog.data.catalogRevision)
})

test('Discovery decodes a rejected query to RegistryError', async () => {
  const traceId = 'a'.repeat(32)
  const problem = {
    type: 'https://id.registrystack.org/problems/registry-discovery/invalid-request',
    title: 'Invalid request', status: 400, detail: 'The Discovery request is invalid.',
    code: 'request.invalid', traceId,
  }
  let responseTrace = traceId
  const client = new Client(new Transport({
    baseUrl: 'https://directory.example',
    fetch: async () => Response.json(problem, { status: 400, headers: {
      'content-type': 'application/problem+json', traceparent: '00-' + responseTrace + '-' + 'b'.repeat(16) + '-01',
    } }),
  }))
  await assert.rejects(client.call('getV1Services'),
    (error: unknown) => error instanceof RegistryError && error.status === 400 && error.code === problem.code)
  responseTrace = 'c'.repeat(32)
  await assert.rejects(client.call('getV1Services'),
    (error: unknown) => error instanceof RegistryError && error.status === 400 && error.problem === undefined)
})

test('Discovery accepts the fallback and compatible new problem types', async () => {
  const prefix = 'https://id.registrystack.org/problems/registry-discovery/'
  const traceId = 'a'.repeat(32)
  const problem = { type: prefix + 'not-found', title: 'Not found', status: 404,
    code: 'request.not-found', detail: 'The requested Discovery resource was not found.', traceId: traceId as string | undefined,
    additional: true }
  const client = new Client(new Transport({
    baseUrl: 'https://directory.example',
    fetch: async () => Response.json(problem, { status: problem.status, headers: {
      'content-type': 'application/problem+json',
      ...(problem.traceId ? { traceparent: '00-' + traceId + '-' + 'b'.repeat(16) + '-01' } : {}),
    } }),
  }))
  const refused = (error: unknown) => error instanceof RegistryError && error.kind === 'refused'
    && error.code === problem.code && error.traceId === problem.traceId && error.problem?.additional === true
  await assert.rejects(client.call('getV1Services'), refused)
  problem.type = prefix + 'future-problem'
  problem.status = 409
  problem.code = 'request.future'
  await assert.rejects(client.call('getV1Services'), refused)
  problem.traceId = undefined
  await assert.rejects(client.call('getV1Services'), refused)
  problem.traceId = 'c'.repeat(32)
  await assert.rejects(client.call('getV1Services'), (error: unknown) =>
    error instanceof RegistryError && error.kind === 'unexpected' && error.problem === undefined)
  problem.traceId = traceId
  problem.type = prefix + 'invalid-request'
  await assert.rejects(client.call('getV1Services'), (error: unknown) =>
    error instanceof RegistryError && error.kind === 'unexpected' && error.problem === undefined)
})

test('Discovery classifies a problem by type, status and code, never by its prose', async () => {
  const prefix = 'https://id.registrystack.org/problems/registry-discovery/'
  const traceId = 'a'.repeat(32)
  const problem: Record<string, unknown> = { type: prefix + 'invalid-request', title: 'Reworded title', status: 400,
    detail: 'Reworded guidance from a compatible server.', code: 'request.invalid', traceId }
  const client = new Client(new Transport({
    baseUrl: 'https://directory.example',
    fetch: async () => Response.json(problem, { status: problem.status as number, headers: {
      'content-type': 'application/problem+json', traceparent: '00-' + traceId + '-' + 'b'.repeat(16) + '-01',
    } }),
  }))
  await assert.rejects(client.call('getV1Services'), (error: unknown) =>
    error instanceof RegistryError && error.kind === 'refused' && error.code === 'request.invalid')
  problem.code = 'request.query-too-long'
  await assert.rejects(client.call('getV1Services'), (error: unknown) =>
    error instanceof RegistryError && error.kind === 'refused' && error.code === 'request.query-too-long'
      && error.problem?.type === prefix + 'invalid-request' && error.traceId === traceId)
  for (const code of ['service.unavailable', 'Not A Code', 7]) {
    problem.code = code
    await assert.rejects(client.call('getV1Services'), (error: unknown) =>
      error instanceof RegistryError && error.kind === 'unexpected' && error.problem === undefined)
  }
  problem.type = prefix + 'future-limit'
  problem.code = 'request.future-limit'
  problem.title = 'x'.repeat(400)
  await assert.rejects(client.call('getV1Services'), (error: unknown) =>
    error instanceof RegistryError && error.kind === 'refused' && error.code === 'request.future-limit'
      && error.problem?.type === prefix + 'future-limit')
})

test('Discovery validates supplied codes on unrecognised problem types', async () => {
  const type = 'https://id.registrystack.org/problems/registry-discovery/future-problem'
  const problem: Record<string, unknown> = { type, status: 409, title: 'Future problem' }
  const client = new Client(new Transport({
    baseUrl: 'https://directory.example',
    fetch: async () => Response.json(problem, { status: 409, headers: {
      'content-type': 'application/problem+json',
    } }),
  }))

  for (const code of ['', 'Request.future', 'request/future', 'request..future',
    'request.future--limit', 'request.future\n', 'x'.repeat(129), 7, null]) {
    problem.code = code
    await assert.rejects(client.call('getV1Services'), (error: unknown) =>
      error instanceof RegistryError && error.kind === 'unexpected'
        && error.code === undefined && error.problem === undefined, JSON.stringify(code))
  }
  for (const code of ['request.future-limit.v2', 'request.invalid', 'x'.repeat(128), undefined]) {
    problem.code = code
    await assert.rejects(client.call('getV1Services'), (error: unknown) =>
      error instanceof RegistryError && error.kind === 'refused'
        && error.code === code && error.problem?.type === type, JSON.stringify(code))
  }
})

test('Discovery requires a string title but classifies a reworded Problem', async (t) => {
  const fixtures = JSON.parse(readFileSync(new URL(
    '../../../crates/registry-discovery-client/tests/fixtures/http-responses.json', import.meta.url,
  ), 'utf8')) as Array<{ name: string; status: number; mediaType: string; body: string; traceparents?: string[]; resolve?: boolean }>
  for (const fixture of fixtures.filter(({ name }) => [
    'reworded-title', 'missing-title', 'mistyped-title', 'status-mismatch',
    'positional-search', 'positional-service', 'positional-resolution', 'positional-alternative',
    'missing-search-items', 'missing-service-id', 'missing-resolve-alternatives',
  ].includes(name))) {
    await t.test(fixture.name, async () => {
      const headers = new Headers({ 'content-type': fixture.mediaType })
      for (const traceparent of fixture.traceparents ?? []) headers.append('traceparent', traceparent)
      const client = new Client(new Transport({
        baseUrl: 'https://directory.example',
        fetch: async () => new Response(fixture.body, { status: fixture.status, headers }),
      }))
      const result = fixture.resolve
        ? client.call('postV1EvidenceTypesResolve', { body: { requirementId: 'urn:example:requirement' } })
        : client.call('getV1Services')
      await assert.rejects(result, (error: unknown) => error instanceof RegistryError
        && (fixture.name === 'reworded-title'
          ? error.kind === 'refused' && error.code === 'request.invalid'
            && error.problem?.title === undefined && error.problem?.detail === undefined && error.detail === undefined
            && new TextDecoder().decode(error.raw) === fixture.body
          : error.kind === 'unexpected' && error.problem === undefined))
    })
  }
})
