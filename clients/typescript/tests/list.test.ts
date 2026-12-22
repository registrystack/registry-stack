import test from 'node:test'
import { make } from './helpers.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { generate } from '../generate.ts'
import { listQuery, type FilterOperator, type ListRules } from '../core.ts'
import { Client } from './fixtures/breg-list.ts'
import { Client as MinimalClient } from '../generated/breg-minimal.ts'
import { Client as FacilityClient } from '../generated/breg-facility.ts'

const fixturePath = new URL('./fixtures/breg-list.openapi.json', import.meta.url)
const fixture = () => JSON.parse(readFileSync(fixturePath, 'utf8'))
const baseUrl = 'https://registry.example.org'
const holderId = '00000000-0000-4000-8000-000000000001'
const licence = { domainData: { licenceNumber: 'L-1', status: 'active' }, recordId: 'r1', revisionId: 'v1' }

function recording(answer: () => Response = () => Response.json({ items: [licence], pageInfo: { nextCursor: 'next-1' }, count: 7 }), profile?: string) {
  const urls: URL[] = []
  const fetch: typeof globalThis.fetch = async (url) => { urls.push(new URL(String(url))); return answer() }
  return { urls, client: make(Client, { baseUrl, profile, token: () => 'fixture', fetch }) }
}
const query = (url: URL) => Object.fromEntries(url.searchParams)

test('batch Get sends one unkeyed read and decodes mixed outcomes in request order', async () => {
  const unknown = '00000000-0000-4000-8000-000000000002'
  const ids = [unknown, holderId]
  const items = [
    { id: unknown, problem: { code: 'resource.not-found' } },
    { id: holderId, record: {
      data: { recordId: holderId, revisionId: '1', domainData: { name: 'North' } },
      meta: { registryId: 'local-directory', datasetId: 'directory', recordTypeId: 'contact' },
    } },
  ]
  let exchanges = 0
  const fetch: typeof globalThis.fetch = async (input, init) => {
    exchanges++
    const url = new URL(String(input))
    assert.equal(url.pathname, '/v1/records/contacts:get')
    assert.equal(url.searchParams.get('accessProfile'), 'directory-editor')
    assert.equal(init?.method, 'POST')
    assert.equal(new Headers(init?.headers).get('idempotency-key'), null)
    assert.deepEqual(JSON.parse(String(init?.body)), { ids })
    return Response.json({ items })
  }
  const client = make(MinimalClient, { baseUrl, token: () => 'fixture', fetch })
  const { data } = await client.call('records.contact.get.many', {
    query: { accessProfile: 'directory-editor' },
    body: { ids },
  })
  assert.deepEqual(data.items, items)
  assert.equal(exchanges, 1)
})

test('the generator types list options from each query profile', () => {
  const output = generate(readFileSync(fixturePath, 'utf8'), { breg: true })
  assert.match(output, /^export interface ListOptions \{$/mu)
  assert.match(output, /accessProfile\?: "licence-holder"; where: \(\{ "holderId": FieldValue<ListRows\["licence"\], "holderId"> \} \| \{ "licenceNumber": FieldValue<[^>]+>; "status": FieldValue<[^>]+> \}\) & \{/u)
  assert.match(output, /accessProfile\?: "licence-officer"; where\?: \{ "expiresOn"\?: Filter<FieldValue<ListRows\["licence"\], "expiresOn">, "range">/u)
  assert.match(output, /orderBy\?: "expiresOn" \| "holderName" \| "holderName desc"; select\?: ReadonlyArray<"expiresOn" \| "fee" \| "holderName" \| "licenceNumber" \| "region" \| "status">; count\?: boolean; limit\?: number/u)
  assert.match(output, /"site": \(CallOptions & \{ accessProfile\?: never; where\?: \{ "siteCode"\?: /u)
})

test('an empty or absent requiredFilters list, as BReg publishes for a profile without one, requires no filter', () => {
  const doc = fixture()
  const officer = doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-officer']
  assert.deepEqual(officer.requiredFilters, [])
  const output = generate(JSON.stringify(doc), { breg: true })
  assert.match(output, /accessProfile\?: "licence-officer"; where\?: \{/u)
  assert.match(output, /\\"licence-officer\\":\{[^}]*\\"maximumPageSize\\":50/u)
  assert.doesNotMatch(output, /\\"licence-officer\\":\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\\"requiredFilters\\"/u)

  delete officer.requiredFilters
  const withoutKey = generate(JSON.stringify(doc), { breg: true })
  assert.match(withoutKey, /accessProfile\?: "licence-officer"; where\?: \{/u)
  assert.doesNotMatch(withoutKey, /\\"licence-officer\\":\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\\"requiredFilters\\"/u)
})

test('the generator preserves requiredFilters objects and minimumLength bounds in listRules', () => {
  const doc = fixture()
  doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [
    { fields: ['holderId'] },
    { fields: ['licenceNumber', 'status'], minimumLength: 1 },
    { fields: ['licenceNumber'], minimumLength: 1024 },
  ]
  const output = generate(JSON.stringify(doc), { breg: true })
  assert.match(output, /\\"requiredFilters\\":\[\{\\"fields\\":\[\\"holderId\\"\]\},\{\\"fields\\":\[\\"licenceNumber\\",\\"status\\"\],\\"minimumLength\\":1\},\{\\"fields\\":\[\\"licenceNumber\\"\],\\"minimumLength\\":1024\}\]/u)
})

for (const [name, change, pointer] of [
  ['a required filter that is not an equality filter', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-officer'].requiredFilters = [{ fields: ['holderName'] }]
  }, 'licence-officer/requiredFilters/0/fields/0'],
  ['an empty required filter alternative', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: [] }]
  }, 'licence-holder/requiredFilters/0/fields'],
  ['a required filter alternative without fields', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{}]
  }, 'licence-holder/requiredFilters/0/fields'],
  ['a duplicate field in a required filter alternative', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ['holderId', 'holderId'] }]
  }, 'licence-holder/requiredFilters/0/fields/1'],
  ['an invalid property name in a required filter alternative', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ["holderId') or (1 eq 1"] }]
  }, 'licence-holder/requiredFilters/0/fields/0'],
  ['a legacy array-of-arrays required filter alternative', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [['holderId']]
  }, 'licence-holder/requiredFilters/0'],
  ['required filters that are not alternative objects', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = ['holderId']
  }, 'licence-holder/requiredFilters/0'],
  ['required filters that are not a list', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = { fields: ['holderId'] }
  }, 'licence-holder/requiredFilters'],
  ['required filters set to null', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = null
  }, 'licence-holder/requiredFilters'],
  ['an unknown property on a required filter alternative', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ['holderId'], unknown: true }]
  }, 'licence-holder/requiredFilters/0/unknown'],
  ['a minimumLength of zero', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ['holderId'], minimumLength: 0 }]
  }, 'licence-holder/requiredFilters/0/minimumLength'],
  ['a negative minimumLength', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ['holderId'], minimumLength: -1 }]
  }, 'licence-holder/requiredFilters/0/minimumLength'],
  ['a fractional minimumLength', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ['holderId'], minimumLength: 1.5 }]
  }, 'licence-holder/requiredFilters/0/minimumLength'],
  ['a minimumLength above the contract bound', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ['holderId'], minimumLength: 1025 }]
  }, 'licence-holder/requiredFilters/0/minimumLength'],
  ['a string minimumLength', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ['holderId'], minimumLength: '3' }]
  }, 'licence-holder/requiredFilters/0/minimumLength'],
  ['a null minimumLength', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ['holderId'], minimumLength: null }]
  }, 'licence-holder/requiredFilters/0/minimumLength'],
  ['a boolean minimumLength', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-holder'].requiredFilters = [{ fields: ['holderId'], minimumLength: true }]
  }, 'licence-holder/requiredFilters/0/minimumLength'],
  ['an unknown filter operator', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-officer'].filterableProperties[0].operators = ['between']
  }, 'licence-officer/filterableProperties/0'],
  ['a profile filed under another name', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-officer'].profile = 'licence-holder'
  }, 'licence-officer'],
  ['a list profile of another kind', (doc: any) => {
    doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-officer'].kind = 'snapshot'
  }, 'licence-officer'],
  ['a maximum page size below one', (doc: any) => {
    doc.paths['/v1/records/sites'].get['x-registry-queryProfile'].maximumPageSize = 0
  }, 'x-registry-queryProfile'],
  ['a property name that is not an identifier', (doc: any) => {
    doc.paths['/v1/records/sites'].get['x-registry-queryProfile'].selectableProperties = ["label') or (1 eq 1"]
  }, 'x-registry-queryProfile/selectableProperties/0'],
  ['both profile forms on one operation', (doc: any) => {
    const operation = doc.paths['/v1/records/sites'].get
    operation['x-registry-queryProfiles'] = { 'site-planner': operation['x-registry-queryProfile'] }
  }, 'sites/get'],
  ['several profiles on a route without an access profile parameter', (doc: any) => {
    const operation = doc.paths['/v1/records/licences'].get
    operation.parameters = operation.parameters.filter((entry: any) => !entry.$ref.endsWith('/accessProfile'))
  }, 'licences/get'],
] as const) {
  test('the generator refuses ' + name, () => {
    const doc = fixture()
    change(doc)
    assert.throws(() => generate(JSON.stringify(doc), { breg: true }), (error: Error) => error.message.includes(pointer))
  })
}

test('list builds the query from where, orderBy, select, limit and count', async () => {
  const { urls, client } = recording()
  const page = await client.list('licence', {
    accessProfile: 'licence-officer',
    where: {
      status: ['active', 'suspended'], region: 'north', holderName: { startsWith: "O'Br" },
      expiresOn: { lt: '2028-01-01', ge: '2027-01-01' }, suspendedOn: { isNull: true }, fee: 25.5,
    },
    orderBy: 'holderName desc', select: ['licenceNumber', 'status'], limit: 25, count: true,
  })
  assert.deepEqual(page, { items: [{ id: licence.recordId, revision: licence.revisionId, data: licence.domainData }], nextCursor: 'next-1', count: 7 })
  assert.equal(urls[0]!.pathname, '/v1/records/licences')
  assert.deepEqual(query(urls[0]!), {
    accessProfile: 'licence-officer',
    $filter: "status in ('active','suspended') and region eq 'north' and startswith(holderName,'O''Br')" +
      " and expiresOn ge '2027-01-01' and expiresOn lt '2028-01-01' and suspendedOn eq null and fee eq 25.5",
    $orderby: 'holderName desc', $select: 'licenceNumber,status', limit: '25', $count: 'true',
  })
})

test('a call profile beats the default on a list, and a list without a profile parameter sends none', async () => {
  const { urls, client } = recording(() => Response.json({ items: [], pageInfo: { nextCursor: null } }), 'licence-officer')
  await client.list('licence', { accessProfile: 'licence-holder', where: { holderId } })
  await client.list('licence', { where: { region: 'north' } })
  await client.list('site')
  assert.deepEqual(urls.map(url => url.searchParams.get('accessProfile')), ['licence-holder', 'licence-officer', null])
})

test('list and generated page methods preserve the returned cursor and send only it and the profile', async () => {
  const opaque = 'opaque+/='
  const { urls, client } = recording(() => Response.json({
    items: [],
    pageInfo: { nextCursor: opaque },
  }))
  const first = await client.list('licence', {
    accessProfile: 'licence-officer', where: { status: 'active' }, limit: 3,
  })
  assert.equal(first.nextCursor, opaque)
  await client.list('licence', { accessProfile: 'licence-officer', cursor: first.nextCursor! })

  const options = { query: { accessProfile: 'licence-officer', limit: 3, $filter: "status eq 'active'" } } as const
  const page = await client.records_licence_listPage(options)
  assert.equal(page.nextCursor, opaque)
  await client.records_licence_listPage(options, page.nextCursor!)
  assert.deepEqual(urls.map(query), [
    { accessProfile: 'licence-officer', $filter: "status eq 'active'", limit: '3' },
    { accessProfile: 'licence-officer', cursor: opaque },
    { accessProfile: 'licence-officer', limit: '3', $filter: "status eq 'active'" },
    { accessProfile: 'licence-officer', cursor: opaque },
  ])
  for (const index of [1, 3]) {
    assert.equal(urls[index]!.searchParams.size, 2)
    assert.match(urls[index]!.search, /cursor=opaque%2B%2F%3D/u)
  }
})

test('a single-profile route sends no access profile', async () => {
  const { urls, client } = recording(() => Response.json({ items: [], pageInfo: { nextCursor: null } }))
  await client.list('site', { where: { siteCode: 'S-1' }, orderBy: 'label' })
  await client.list('site')
  await client.list('site', { cursor: 'next-2' })
  await client.records_site_listPage({ query: { limit: 3 } }, 'next-3')
  assert.deepEqual(urls.map(query), [{ $filter: "siteCode eq 'S-1'", $orderby: 'label' }, {}, { cursor: 'next-2' },
    { cursor: 'next-3' }])
})

test('a profile with required filters lists only with one of its alternatives and enforces minimumLength', async () => {
  const { urls, client } = recording(() => Response.json({ items: [], pageInfo: { nextCursor: null } }))
  const refusal = 'Profile `licence-holder` lists only with an equality filter on `holderId`, or on `licenceNumber` and `status` (at least 3 characters)'
  for (const where of [
    undefined,
    { licenceNumber: 'L-1' },
    { licenceNumber: ['L-1'], status: 'active' },
    { licenceNumber: 'L1', status: 'active' },
    { licenceNumber: 'L-1', status: 'ok' },
    { licenceNumber: '😀😀', status: 'active' },
    { licenceNumber: "a'", status: 'active' },
  ]) {
    await assert.rejects(client.list('licence', { accessProfile: 'licence-holder', where } as never),
      (error: unknown) => {
        assert.ok(error instanceof TypeError)
        assert.equal(error.message, refusal)
        return true
      })
  }
  assert.equal(urls.length, 0)
  await client.list('licence', { accessProfile: 'licence-holder', where: { holderId } })
  await client.list('licence', { accessProfile: 'licence-holder', where: { status: 'active', licenceNumber: 'L-1' } })
  await client.list('licence', { accessProfile: 'licence-holder', where: { status: 'active', licenceNumber: '😀😀😀' } })
  await client.list('licence', { accessProfile: 'licence-holder', where: { status: 'active', licenceNumber: "a'b" } })
  await client.list('licence', { accessProfile: 'licence-holder', where: { holderId, licenceNumber: 'L1', status: 'ok' } as never })
  assert.deepEqual(urls.map(url => url.searchParams.get('$filter')), [
    `holderId eq '${holderId}'`,
    "status eq 'active' and licenceNumber eq 'L-1'",
    "status eq 'active' and licenceNumber eq '😀😀😀'",
    "status eq 'active' and licenceNumber eq 'a''b'",
    `holderId eq '${holderId}' and licenceNumber eq 'L1' and status eq 'ok'`,
  ])
})

test('list filters a reference by a hierarchy node when the profile publishes the within operator', async () => {
  const doc = fixture()
  const officer = doc.paths['/v1/records/licences'].get['x-registry-queryProfiles']['licence-officer']
  officer.filterableProperties.find((filter: any) => filter.property === 'region').operators.push('within')
  assert.match(generate(JSON.stringify(doc), { breg: true }), /"region"\?: Filter<FieldValue<ListRows\["licence"\], "region">, "equals" \| "in" \| "within">/u)

  const rules = (operators: FilterOperator[]): ListRules => ({
    accessProfileParameter: true,
    profiles: { officer: { filterable: { unit: operators }, sortable: {}, selectable: [] } as any },
  })
  const where = { unit: { within: holderId } }
  assert.equal(listQuery(rules(['within']), { accessProfile: 'officer', where }).$filter, "within(unit,'" + holderId + "')")
  assert.throws(() => listQuery(rules(['equals']), { accessProfile: 'officer', where }),
    { message: '`unit` cannot be filtered with within under profile `officer`' })
})

test('list explains a refusal from the profile and never repeats a value', async () => {
  const { urls, client } = recording()
  const officer = { accessProfile: 'licence-officer' } as const
  const cases: Array<[object, string]> = [
    [{ ...officer, where: { region: { startsWith: 'n' } } }, '`region` cannot be filtered with prefix under profile `licence-officer`'],
    [{ ...officer, where: { licenceNumber: 'L-1' } }, '`licenceNumber` cannot be filtered under profile `licence-officer`'],
    [{ ...officer, where: { 'Alice Example': 'x' } }, 'A property cannot be filtered under profile `licence-officer`'],
    [{ ...officer, where: { status: null } }, 'Use isNull to filter on a missing value'],
    [{ ...officer, where: { status: [] } }, 'An in filter needs 1 to 100 values'],
    [{ ...officer, where: { status: Array.from({ length: 101 }, () => 'active') } }, 'An in filter needs 1 to 100 values'],
    [{ ...officer, where: { fee: Number.NaN } }, 'Filter values must be strings, booleans or plain decimal numbers'],
    [{ ...officer, where: { fee: 1e21 } }, 'Filter values must be strings, booleans or plain decimal numbers'],
    [{ ...officer, where: { fee: {} } }, 'A filter is a value, a list of values, or one of startsWith, contains, within, isNull, gt, ge, lt and le'],
    [{ ...officer, where: { holderName: { startsWith: 'a', contains: 'b' } } },
      'A filter is a value, a list of values, or one of startsWith, contains, within, isNull, gt, ge, lt and le'],
    [{ ...officer, orderBy: 'region' }, '`region` cannot be sorted that way under profile `licence-officer`'],
    [{ ...officer, orderBy: 'expiresOn desc' }, '`expiresOn` cannot be sorted that way under profile `licence-officer`'],
    [{ ...officer, orderBy: 'Alice Example' }, 'A property cannot be sorted that way under profile `licence-officer`'],
    [{ ...officer, select: [] }, '`select` needs at least one property'],
    [{ ...officer, select: ['fee', 'fee'] }, '`select` names a property twice'],
    [{ ...officer, select: ['suspendedOn'] }, '`suspendedOn` cannot be selected under profile `licence-officer`'],
    [{ ...officer, limit: 0 }, '`limit` must be a whole number from 1 to 50 under profile `licence-officer`'],
    [{ ...officer, limit: 51 }, '`limit` must be a whole number from 1 to 50 under profile `licence-officer`'],
    [{ ...officer, limit: 1.5 }, '`limit` must be a whole number from 1 to 50 under profile `licence-officer`'],
    [{ accessProfile: 'licence-holder', where: { holderId, region: 'private' } }, '`region` cannot be filtered under profile `licence-holder`'],
    [{ accessProfile: 'licence-holder', where: { holderId }, count: true }, 'Profile `licence-holder` does not allow count'],
    [{ ...officer, count: 'yes' }, '`count` must be true or false'],
    [{ ...officer, where: 'status eq 1' }, '`where` must be an object'],
    [{ where: { region: 'north' } }, 'This list needs an access profile'],
    [{ accessProfile: 'Alice Example' }, 'Unknown access profile'],
  ]
  for (const [options, message] of cases) {
    await assert.rejects(client.list('licence', options as never), { name: 'TypeError', message })
  }
  await assert.rejects(client.list('site', { accessProfile: 'site-planner' } as never),
    { name: 'TypeError', message: 'This list takes no access profile' })
  await assert.rejects(client.list('missing' as never, {} as never), { name: 'TypeError', message: 'Unknown record type for list' })
  assert.equal(urls.length, 0)
})

test('list keeps the call options and returns typed rows from a real BReg document', async () => {
  const seen: Array<{ url: URL; signal: unknown }> = []
  const facility = make(FacilityClient, { baseUrl, token: () => 'fixture', fetch: async (url, init) => {
    seen.push({ url: new URL(String(url)), signal: init?.signal })
    return Response.json({ items: [], meta: { datasetId: 'facility-registry', recordTypeId: 'facility-assignment', registryId: 'facility-registry' },
      pageInfo: { nextCursor: null } })
  } })
  const page = await facility.list('facility-assignment', {
    accessProfile: 'facility-reader', where: { facility: [holderId], operator: { isNull: false } }, select: ['facility'],
  })
  assert.deepEqual(page, { items: [], nextCursor: null })
  assert.deepEqual(query(seen[0]!.url), { accessProfile: 'facility-reader',
    $filter: `facility in ('${holderId}') and operator ne null`, $select: 'facility' })
  await assert.rejects(facility.list('facility-assignment', { accessProfile: 'facility-reader', signal: AbortSignal.abort() }),
    { name: 'RegistryError', reason: 'aborted' })
  assert.equal(seen.length, 1)
})

function typeChecks(client: Client, facility: FacilityClient) {
  // @ts-expect-error a profile with required filters lists only with one of its alternatives.
  client.list('licence', { accessProfile: 'licence-holder' })
  // @ts-expect-error an in filter does not satisfy a required filter.
  client.list('licence', { accessProfile: 'licence-holder', where: { licenceNumber: ['L-1'], status: 'active' } })
  // @ts-expect-error half an alternative is not enough.
  client.list('licence', { accessProfile: 'licence-holder', where: { licenceNumber: 'L-1' } })
  client.list('licence', { accessProfile: 'licence-holder', where: { licenceNumber: 'L-1', status: 'active' } })
  client.list('licence', { accessProfile: 'licence-holder', where: { holderId } })
  client.list('licence', { where: { region: 'north' } })
  // @ts-expect-error count is not allowed under this profile.
  client.list('licence', { accessProfile: 'licence-holder', where: { holderId }, count: true })
  // @ts-expect-error region is not filterable by prefix.
  client.list('licence', { accessProfile: 'licence-officer', where: { region: { startsWith: 'n' } } })
  // @ts-expect-error licenceNumber is not filterable under the officer profile.
  client.list('licence', { accessProfile: 'licence-officer', where: { licenceNumber: 'L-1' } })
  // @ts-expect-error a status value comes from the record type.
  client.list('licence', { accessProfile: 'licence-officer', where: { status: 'lapsed' } })
  // @ts-expect-error region is not sortable.
  client.list('licence', { accessProfile: 'licence-officer', orderBy: 'region' })
  // @ts-expect-error expiresOn sorts ascending only.
  client.list('licence', { accessProfile: 'licence-officer', orderBy: 'expiresOn desc' })
  // @ts-expect-error fee is not selectable under the holder profile.
  client.list('licence', { accessProfile: 'licence-holder', where: { holderId }, select: ['fee'] })
  // @ts-expect-error the site list has one profile and takes no access profile.
  client.list('site', { accessProfile: 'site-planner' })
  // @ts-expect-error not a list operation with query profiles.
  client.list('missing')
  client.list('licence', { accessProfile: 'licence-officer', where: {
    expiresOn: { ge: '2027-01-01' }, suspendedOn: { isNull: false }, holderName: { contains: 'Br' }, fee: 3,
  }, orderBy: 'holderName desc', count: true, limit: 10 }).then(page => page.count)
  client.list('site').then(page => {
    const code: string | undefined = page.items[0]?.data.siteCode
    // @ts-expect-error rows are typed.
    return page.items[0]?.data.missing ?? code
  })
  // @ts-expect-error page size is exposed as limit.
  client.list('licence', { accessProfile: 'licence-officer', top: 3 })
  // @ts-expect-error continuation is exposed as cursor.
  client.list('licence', { accessProfile: 'licence-officer', after: 'opaque' })
  // @ts-expect-error the raw BReg query exposes limit.
  client.records_licence_listPage({ query: { accessProfile: 'licence-officer', $top: 3 } })
  // @ts-expect-error the raw BReg query exposes cursor.
  client.call('records.licence.list', { query: { accessProfile: 'licence-officer', $skiptoken: 'opaque' } })
  // @ts-expect-error facility-assignment filters facility by equality, in and null checks only.
  facility.list('facility-assignment', { accessProfile: 'facility-reader', where: { facility: { startsWith: 'a' } } })
}
void typeChecks

test('continuation skips required filters and refuses new query options before dispatch', async () => {
  const { urls, client } = recording()
  await client.list('licence', { accessProfile: 'licence-holder', cursor: 'cursor' })
  for (const extra of [{ where: { holderId } }, { orderBy: 'expiresOn' }, { select: ['status'] }, { count: false }, { limit: 5 }]) {
    await assert.rejects(client.list('licence', { accessProfile: 'licence-holder', cursor: 'private', ...extra } as never),
      { name: 'TypeError', message: 'Use cursor without first-page query options.' })
  }
  await assert.rejects(client.list('licence', { accessProfile: 'licence-holder', cursor: '' }),
    { name: 'TypeError', message: 'Use a nonempty cursor.' })
  assert.deepEqual(urls.map(query), [{ accessProfile: 'licence-holder', cursor: 'cursor' }])
})

test('a list that requires its profile refuses without one, even when it publishes only one', async () => {
  const { client, urls } = recording()
  await assert.rejects(client.list('permit', {} as never), { name: 'TypeError', message: 'This list needs an access profile' })
  assert.equal(urls.length, 0)
  await client.list('permit', { accessProfile: 'permit-clerk' })
  assert.deepEqual(urls.map(query), [{ accessProfile: 'permit-clerk' }])
})

test('a client default the record type does not publish is refused with a message that says so', async () => {
  const unpublished = { name: 'TypeError', message: "The client's default access profile is not one this record type publishes, so name one on the call." }
  const { client, urls } = recording(undefined, 'licence-officer')
  await assert.rejects(client.list('permit', {} as never), unpublished)
  await assert.rejects(client.list('permit', { cursor: 'cursor' } as never), unpublished)
  assert.equal(urls.length, 0)
  const facility = make(FacilityClient, { baseUrl, token: () => 'fixture', profile: 'facility-reader', fetch: async () => { throw new Error('nothing is sent') } })
  await assert.rejects(facility.list('directory-entry'), unpublished)
  await assert.rejects(facility.read('directory-entry', holderId), { name: 'TypeError', message: "The client's default access profile is not one this record type publishes, so name one on the call." })
  // A profile the call names itself keeps the plain message.
  await assert.rejects(facility.list('directory-entry', { accessProfile: 'private' } as never), { name: 'TypeError', message: 'Unknown access profile' })
  await assert.rejects(facility.read('directory-entry', holderId, { accessProfile: 'private' } as never),
    { name: 'TypeError', message: 'Unknown access profile for reading directory-entry.' })
})

test('list and read return the same facility row and preserve the sub-collection methods', async () => {
  const row = { recordId: holderId, revisionId: '1', domainData: { name: 'Clinic' } }
  const meta = { datasetId: 'facility-registry', recordTypeId: 'facility', registryId: 'facility-registry' }
  const urls: URL[] = []
  const client = make(FacilityClient, { baseUrl, token: () => 'fixture', fetch: async url => {
    const address = new URL(String(url))
    urls.push(address)
    if (address.pathname.endsWith('/operators')) {
      return Response.json({ items: [], pageInfo: { nextCursor: null }, meta: { ...meta, recordTypeId: 'operator' } })
    }
    return Response.json(address.pathname.endsWith(holderId) ? { data: row, meta } : { items: [row], pageInfo: { nextCursor: null }, meta })
  } })
  const { items: [item] } = await client.list('facility', { accessProfile: 'facility-reader' })
  assert.deepEqual(item, { id: holderId, revision: '1', data: { name: 'Clinic' } })
  assert.deepEqual(await client.read('facility', item!.id, { accessProfile: 'facility-reader' }), item)
  assert.equal(urls[1]?.pathname, '/v1/records/facilities/' + holderId)
  assert.deepEqual(query(urls[1]!), { accessProfile: 'facility-reader' })
  assert.deepEqual((await client.call('records.facility.path.operators', {
    path: { record_id: holderId }, query: { accessProfile: 'facility-reader' },
  })).data.items, [])
  const options = { path: { record_id: holderId }, query: { accessProfile: 'facility-reader', limit: 3 } } as const
  assert.deepEqual((await client.records_facility_path_operatorsPage(options)).items, [])
  assert.deepEqual((await client.records_facility_path_operatorsPage(options, 'opaque+/=')).items, [])
  assert.deepEqual(urls.slice(2).map(query), [
    { accessProfile: 'facility-reader' },
    { accessProfile: 'facility-reader', limit: '3' },
    { accessProfile: 'facility-reader', cursor: 'opaque+/=' },
  ])
})

test('read refuses a private profile locally and preserves a 404 refusal', async () => {
  const calls: string[] = []
  const client = make(FacilityClient, { baseUrl, token: () => 'fixture', fetch: async url => {
    calls.push(String(url))
    return new Response(JSON.stringify({ type: 'https://id.registrystack.org/problems/registry-breg/resource/not-found', title: 'Not Found', status: 404, code: 'resource.not-found', detail: 'The requested resource was not found.', traceId: '11111111111111111111111111111111' }),
      { status: 404, headers: { 'Content-Type': 'application/problem+json' } })
  } })
  await assert.rejects(client.read('facility', holderId, { accessProfile: 'private' } as never),
    { name: 'TypeError', message: 'Unknown access profile for reading facility.' })
  assert.equal(calls.length, 0)
  await assert.rejects(client.read('facility', holderId), { kind: 'refused', status: 404 })
  assert.equal(new URL(calls[0]!).searchParams.get('accessProfile'), null)
  await assert.rejects(client.read('facility', holderId, { accessProfile: 'facility-reader' }), { kind: 'refused', status: 404 })
  assert.equal(new URL(calls[1]!).searchParams.get('accessProfile'), 'facility-reader')
  assert.equal(calls.length, 2)
})

function readTypeChecks(client: FacilityClient, licence: Client) {
  void client.read('facility', holderId)
  // @ts-expect-error the get route declares its profiles
  void client.read('facility', holderId, { accessProfile: 'operator-editor' })
  // @ts-expect-error sub-collections use call or their generated page method
  void client.list('records.facility.path.operators')
  // @ts-expect-error a continuation carries the original filters
  void licence.list('licence', { accessProfile: 'licence-officer', cursor: 'cursor', count: false })
  // @ts-expect-error a continuation keeps the first page's size, so it takes no limit
  void licence.list('licence', { accessProfile: 'licence-officer', cursor: 'cursor', limit: 50 })
  void client.read('facility', holderId, { accessProfile: 'proposal-reviewer' }).then(row => {
    const name: string | undefined = row.data.name
    // @ts-expect-error the facility row only exposes declared domain fields
    return row.data.missing ?? name
  })
}
void readTypeChecks


test('list checks filters against the default profile and reuses it for continuation', async () => {
  const { client, urls } = recording(undefined, 'licence-officer')
  const page = await client.list('licence', { where: { region: 'north' } })
  await assert.rejects(client.list('licence', { where: { licenceNumber: 'L-1' } } as never),
    { name: 'TypeError', message: '`licenceNumber` cannot be filtered under profile `licence-officer`' })
  await client.list('licence', { cursor: page.nextCursor! })
  assert.deepEqual(urls.map(query), [
    { accessProfile: 'licence-officer', $filter: "region eq 'north'" },
    { accessProfile: 'licence-officer', cursor: 'next-1' },
  ])
})

test('an explicit list profile overrides the default when checking filters and sending', async () => {
  const { client, urls } = recording(undefined, 'licence-officer')
  await client.list('licence', { accessProfile: 'licence-holder', where: { holderId } })
  assert.equal(urls.length, 1)
  assert.equal(query(urls[0]!).accessProfile, 'licence-holder')
})

test('read sends the default profile and lets the call override it', async () => {
  const row = { recordId: holderId, revisionId: '1', domainData: { name: 'Clinic' } }
  const meta = { datasetId: 'facility-registry', recordTypeId: 'facility', registryId: 'facility-registry' }
  const urls: URL[] = []
  const client = make(FacilityClient, { baseUrl, profile: 'facility-reader', token: () => 'fixture', fetch: async url => {
    urls.push(new URL(String(url)))
    return Response.json({ data: row, meta })
  } })
  await client.read('facility', holderId)
  await client.read('facility', holderId, { accessProfile: 'proposal-reviewer' })
  assert.deepEqual(urls.map(query), [{ accessProfile: 'facility-reader' }, { accessProfile: 'proposal-reviewer' }])
})
