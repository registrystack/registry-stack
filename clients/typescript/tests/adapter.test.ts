import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { RegistryError, Transport, allPages } from '../core.ts'
import { generate } from '../generate.ts'
import { Client } from '../generated/adapter-dhis2-tracker.ts'

const meta = {
  datasetIdentifier: 'persons',
  recordTypeIdentifier: 'person',
  registryIdentifier: 'dhis2-tracker-registry',
}
const digest = 'sha256:' + 'a'.repeat(64)
const requestId = 'b'.repeat(32)
const problemHeaders = { 'content-type': 'application/problem+json' }

test('Adapter acquires a fresh bearer per call, reads the effective contract and record, and paginates search', async () => {
  let acquired = 0
  let searchCalls = 0
  const client = new Client(new Transport({
    baseUrl: 'https://adapter.example',
    token: () => 'fixture-bearer-' + ++acquired,
    fetch: async (url, init) => {
      const address = new URL(String(url))
      const headers = new Headers(init?.headers)
      assert.equal(headers.get('authorization'), 'Bearer fixture-bearer-' + acquired)
      assert.equal(headers.has('idempotency-key'), false)
      assert.equal(init?.credentials, 'omit')
      switch (address.pathname) {
        case '/.well-known/registry-adapter/effective-contract':
          return Response.json({
            apiVersion: 'id.registrystack.org/formats/adapter/effective-contract/v1alpha1',
            kind: 'AdapterEffectiveContract',
            digest,
            readiness: { ready: true, configuration: 'ready', journal: 'ready' },
            contract: {
              schemaDialect: 'https://json-schema.org/draft/2020-12/schema',
              project: { id: 'dhis2-tracker-example', version: '1.0.0' },
              profileVersion: '1',
              artifactDeploymentDigest: digest,
              authentication: { scheme: 'bearer', audience: 'urn:example:adapter', clientAdmission: 'allowlist' },
              authority: {
                callerMode: 'trusted-machine',
                representedSubject: 'unsupported',
                personalDelegation: 'unsupported',
                targetBinding: 'unsupported',
                rowDisclosureAuthority: 'not-granted',
                fieldDisclosureAuthority: 'not-granted',
              },
              operations: [],
              unserved: [],
              problemSchema: {},
              protocolProblems: {
                schema: {},
                problems: [
                  { code: 'adapter.contract.precondition-failed', status: 412, title: 'Effective contract precondition failed' },
                  { code: 'adapter.contract.unavailable', status: 503, title: 'Effective contract unavailable' },
                ],
              },
            },
          })
        case '/v1/records/person/person-1':
          assert.equal(headers.get('x-registry-adapter-contract'), digest)
          return Response.json({
            data: {
              recordIdentifier: 'person-1',
              domainData: { org_unit: 'OU-1', tracked_entity_type: 'person' },
            },
            meta,
          })
        case '/v1/records/person':
          assert.equal(address.searchParams.get('limit'), '2')
          if (++searchCalls === 1) {
            assert.equal(address.searchParams.get('cursor'), null)
            return Response.json({
              items: [{ recordIdentifier: 'person-1', domainData: { org_unit: 'OU-1', tracked_entity_type: 'person' } }],
              meta,
              pageInfo: { nextCursor: 'cursor-2' },
            })
          }
          assert.equal(address.searchParams.get('cursor'), 'cursor-2')
          return Response.json({
            items: [{ recordIdentifier: 'person-2', domainData: { org_unit: 'OU-2', tracked_entity_type: 'person' } }],
            meta,
            pageInfo: {},
          })
        default:
          assert.fail('Unexpected route ' + address.pathname)
      }
    },
  }))

  const contract = await client.call('adapter-effective-contract')
  assert.equal(contract.data.digest, digest)
  assert.equal(contract.data.contract.protocolProblems.problems[0].code, 'adapter.contract.precondition-failed')
  assert.equal(contract.data.contract.protocolProblems.problems[1].code, 'adapter.contract.unavailable')

  const person = await client.call('records-get.person', {
    path: { record_id: 'person-1' },
    headers: { 'x-registry-adapter-contract': digest },
  })
  assert.equal(person.data.data.recordIdentifier, 'person-1')
  assert.equal(person.data.data.domainData.org_unit, 'OU-1')

  const people = await allPages(cursor => client.records_search_personPage({ query: { limit: 2 } }, cursor))
  assert.deepEqual(people.map(item => item.recordIdentifier), ['person-1', 'person-2'])
  assert.equal(searchCalls, 2)
  assert.equal(acquired, 4)
})

test('Adapter writes send generated or caller-supplied Idempotency-Key and optional contract pin', async () => {
  const seenKeys: string[] = []
  const body = {
    data: {
      recordIdentifier: 'person-1',
      domainData: { org_unit: 'OU-1', tracked_entity_type: 'person' },
    },
  }
  const client = new Client(new Transport({
    baseUrl: 'https://adapter.example',
    token: () => 'fixture-writer',
    fetch: async (url, init) => {
      const address = new URL(String(url))
      const headers = new Headers(init?.headers)
      const key = headers.get('idempotency-key')
      assert.ok(key, 'Adapter writes must carry Idempotency-Key')
      seenKeys.push(key)
      assert.deepEqual(JSON.parse(String(init?.body)), body)
      if (init?.method === 'POST' && address.pathname === '/v1/records/person') {
        assert.equal(headers.get('x-registry-adapter-contract'), digest)
        return Response.json({ data: body.data.domainData, meta }, { status: 201 })
      }
      if (init?.method === 'PUT' && address.pathname === '/v1/records/person/person-1') {
        return Response.json({ data: body.data.domainData, meta }, { status: 200 })
      }
      assert.fail('Unexpected request ' + init?.method + ' ' + address.pathname)
    },
  }))

  const created = await client.call('records-create.person', {
    body,
    headers: { 'x-registry-adapter-contract': digest },
  })
  assert.equal(created.status, 201)
  assert.match(created.idempotencyKey!, /^[a-f0-9-]{36}$/u)
  assert.equal(seenKeys[0], created.idempotencyKey)

  const replayed = await client.call('records-create.person', {
    body,
    headers: { 'x-registry-adapter-contract': digest },
    idempotencyKey: created.idempotencyKey,
  })
  assert.equal(seenKeys[1], created.idempotencyKey)
  assert.equal(replayed.idempotencyKey, created.idempotencyKey)

  const updated = await client.call('records-update.person', {
    path: { record_id: 'person-1' },
    body,
    idempotencyKey: 'caller-update-key',
  })
  assert.equal(updated.status, 200)
  assert.equal(seenKeys[2], 'caller-update-key')
  assert.equal(updated.idempotencyKey, 'caller-update-key')
})

test('Adapter decodes profile and protocol problem+json failures into RegistryError', async () => {
  const replies: Array<{ status: number; body: Record<string, unknown> }> = [
    { status: 404, body: { code: 'source.not-found', status: 404, title: 'the record could not be found' } },
    {
      status: 409,
      body: {
        code: 'source.write-partial',
        status: 409,
        title: 'the write was only partially accepted',
        data: { imported: 1, updated: 0, ignored: 0, rejected: 1 },
      },
    },
    {
      status: 412,
      body: {
        code: 'adapter.contract.precondition-failed',
        status: 412,
        title: 'Effective contract precondition failed',
        requestId,
      },
    },
    {
      status: 503,
      body: {
        code: 'adapter.contract.unavailable',
        status: 503,
        title: 'Effective contract unavailable',
        requestId,
      },
    },
    {
      status: 503,
      body: {
        code: 'source.breaker',
        status: 503,
        title: 'the circuit protecting the source is open',
      },
    },
  ]
  const client = new Client(new Transport({
    baseUrl: 'https://adapter.example',
    token: () => 'fixture',
    fetch: async () => {
      const next = replies.shift()!
      return Response.json(next.body, { status: next.status, headers: problemHeaders })
    },
  }))

  await assert.rejects(
    client.call('records-get.person', { path: { record_id: 'missing' } }),
    (error: unknown) => error instanceof RegistryError
      && error.kind === 'refused'
      && error.status === 404
      && error.code === 'source.not-found'
      && error.outcomeUnknown === false,
  )

  const writeBody = {
    data: {
      recordIdentifier: 'person-1',
      domainData: { org_unit: 'OU-1', tracked_entity_type: 'person' },
    },
  }
  await assert.rejects(
    client.call('records-create.person', { body: writeBody }),
    (error: unknown) => error instanceof RegistryError
      && error.kind === 'refused'
      && error.status === 409
      && error.code === 'source.write-partial'
      && (error.problem?.data as Record<string, unknown> | undefined)?.rejected === 1
      && error.outcomeUnknown === false,
  )

  await assert.rejects(
    client.call('records-get.person', {
      path: { record_id: 'person-1' },
      headers: { 'x-registry-adapter-contract': digest },
    }),
    (error: unknown) => error instanceof RegistryError
      && error.kind === 'refused'
      && error.reason === 'stale'
      && error.status === 412
      && error.code === 'adapter.contract.precondition-failed',
  )

  await assert.rejects(
    client.call('records-create.person', { body: writeBody }),
    (error: unknown) => error instanceof RegistryError
      && error.kind === 'unreachable'
      && error.status === 503
      && error.code === 'adapter.contract.unavailable'
      && error.outcomeUnknown === true,
  )

  await assert.rejects(
    client.call('records-get.person', { path: { record_id: 'person-1' } }),
    (error: unknown) => error instanceof RegistryError
      && error.kind === 'unreachable'
      && error.status === 503
      && error.code === 'source.breaker'
      && error.outcomeUnknown === false,
  )
})

test('Adapter readOnly POST classifies dispatch failures and 5xx answers as known-outcome reads', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'registry-adapter-readonly-post-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = dirname(fileURLToPath(new URL('../generate.ts', import.meta.url)))
  const source = readFileSync(
    new URL('../../../products/adapter/fixtures/source-shapes/graphql-cursor-source/generated/openapi.json', import.meta.url),
    'utf8',
  )
  const code = generate(source, { coreImport: join(root, 'core.ts'), schemaImport: join(root, 'schema.ts') })
  const defStart = code.indexOf('const definitions')
  const defBlock = code.slice(defStart, code.indexOf('\n])', defStart))
  const definitions = Object.fromEntries(
    [...defBlock.matchAll(/^ {2}\[("[^"]+"), JSON\.parse\((".*")\)\],$/gmu)]
      .map(([, id, json]) => [JSON.parse(id!), JSON.parse(JSON.parse(json!))]),
  )
  assert.equal(definitions['cases-find.benefit_case']!.keyed, false)
  assert.equal(definitions['cases-find.benefit_case']!.mutating, false)

  const clientFile = join(dir, 'graphql-cursor-source.ts')
  writeFileSync(clientFile, code)
  const { Client: CasesClient } = await import(clientFile)
  let step = 0
  const client = new CasesClient(new Transport({
    baseUrl: 'https://adapter.example',
    token: () => 'fixture',
    fetch: async (url, init) => {
      assert.equal(init?.method, 'POST')
      assert.equal(new URL(String(url)).pathname, '/v2/cases/benefit_case')
      assert.equal(new Headers(init?.headers).has('idempotency-key'), false)
      step += 1
      if (step === 1) {
        return Response.json({
          cases: [{
            applicant_national_id: 'ID-1',
            opened_on: '2026-01-10',
            programme: 'housing',
            status: 'open',
          }],
        })
      }
      if (step === 2) throw new TypeError('network down')
      if (step === 3) {
        return Response.json(
          { family: 'cases.breaker', message: 'the circuit protecting the case service is open', httpStatus: 503 },
          { status: 503, headers: problemHeaders },
        )
      }
      return Response.json(
        { code: 'adapter.contract.unavailable', status: 503, title: 'Effective contract unavailable', requestId },
        { status: 503, headers: problemHeaders },
      )
    },
  }))

  const ok = await client.call('cases-find.benefit_case', { body: { query: { status: 'open' } } })
  assert.equal(ok.status, 200)
  assert.equal(ok.data.cases.length, 1)

  await assert.rejects(
    client.call('cases-find.benefit_case', { body: { query: { status: 'open' } } }),
    (error: unknown) => error instanceof RegistryError
      && error.kind === 'unreachable'
      && error.reason === 'network'
      && error.outcomeUnknown === false,
  )

  await assert.rejects(
    client.call('cases-find.benefit_case', { body: { query: { status: 'open' } } }),
    (error: unknown) => error instanceof RegistryError
      && error.kind === 'unreachable'
      && error.status === 503
      && error.outcomeUnknown === false,
  )

  await assert.rejects(
    client.call('cases-find.benefit_case', { body: { query: { status: 'open' } } }),
    (error: unknown) => error instanceof RegistryError
      && error.kind === 'unreachable'
      && error.status === 503
      && error.code === 'adapter.contract.unavailable'
      && error.outcomeUnknown === false,
  )
})

function typeChecks(client: Client) {
  // @ts-expect-error operation IDs come from the Adapter project contract.
  client.call('records-delete.person')
  // @ts-expect-error record_id is required on records-get.person.
  client.call('records-get.person')
  // @ts-expect-error org_unit is required by the person record schema.
  client.call('records-create.person', { body: { data: { recordIdentifier: 'p-1', domainData: { tracked_entity_type: 'person' } } } })
  client.records_search_personPage().then(page => {
    // @ts-expect-error record fields come from the Adapter project contract.
    return page.items[0]?.domainData.missing
  })
}
void typeChecks
