import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { RegistryError } from '../core.ts'
import test from 'node:test'
import { decodeSessionRoutes } from '../checked-session-routes.ts'
import { generateService } from '../generate-service.ts'

const apiVersion = 'id.registrystack.org/formats/platform/session-checked-routes/v1alpha1'
const kind = 'PlatformSessionCheckedRoutes'
const fixture = () => ({ apiVersion, kind, routes: [
  { id: 'store', product: 'documents', prefix: '/api/files/', signIns: ['citizen'] },
  { id: 'write', product: 'breg', prefix: '/api/registry/', signIns: ['citizen', 'staff'] },
] })
const historicalFixture = () => ({ ...fixture(), routes: [
  { id: 'review', product: 'casework', prefix: '/api/review/', signIns: ['staff'] },
  ...fixture().routes,
] })
const bindings = { intake: 'write', documents: 'store' }
const description = {
  registers: { prior: { register: 'adapter-dhis2-tracker', kind: 'adapter' as const }, intake: { register: 'breg-facility', authorProfiles: ['facility-correction-author'] } },
  products: ['documents'],
}

test('checked declarations reject invalid authored JSON and structural drift without reflecting keys', () => {
  const valid = JSON.stringify(fixture())
  assert.deepEqual(decodeSessionRoutes(valid), fixture())
  for (const source of [
    valid.replace('"kind":', '"\\u006bind":"ignored","kind":'),
    valid.replace('"product":', '"private-marker":0,"product":'),
    valid.replace('/api/files/', '/api/registry/child/'),
    valid.replace('/api/files/', '/api/./review/'),
    valid.replace('/api/files/', '/api/review/\\n'),
    valid.replace('/api/files/', '/Session/review/'),
    valid.replace('"staff"', '[[[["staff"]]]]'),
    JSON.stringify({ ...fixture(), routes: fixture().routes.reverse() }),
    valid + ' true',
    '/* comments */' + valid,
  ]) {
    assert.throws(() => decodeSessionRoutes(source), (error: Error) =>
      error.message.includes('session.checked-routes.') && !error.message.includes('private-marker'))
  }
})

test('checked generation requires one explicit browser binding per row', () => {
  const service = generateService(description, { sessionRoutes: { declaration: fixture(), bindings } })
  assert.match(service, /member1\(transport, \{ routePrefix: "\/api\/registry\/"/u)
  assert.match(service, /transport\.register\("\/api\/files\/"\)/u)
  assert.doesNotMatch(service, /"citizen"|"staff"|PlatformSessionCheckedRoutes|checked-session-routes/u)
  const matching = generateService(description, {
    registers: { intake: { routePrefix: '/api/registry' } },
    sessionRoutes: { declaration: fixture(), bindings },
  })
  assert.match(matching, /options\?\.routePrefix \?\? "\/api\/registry"/u)
  for (const products of [['evidence'], ['scheduling'], ['casework', 'documents', 'casework']]) {
    assert.throws(() => generateService({ ...description, products }, { sessionRoutes: { declaration: fixture(), bindings } }),
      /session\.checked-routes\.product/u)
  }
  assert.throws(() => generateService(description, {
    sessionRoutes: { declaration: fixture(), bindings: { ...bindings, prior: 'write' } },
  }), /session\.checked-routes\./u)
  assert.throws(() => generateService(description, {
    registers: { intake: { routePrefix: '/wrong/' } },
    sessionRoutes: { declaration: fixture(), bindings },
  }), /session\.checked-routes\.prefix-conflict/u)
  const declaration = fixture()
  Object.defineProperty(declaration.routes[0], 'prefix', { get() { assert.fail('accessor ran') } })
  assert.throws(() => generateService(description, { sessionRoutes: { declaration, bindings } }), /session\.checked-routes\.shape/u)
})

test('checked declarations reject historical Casework at the product pointer', () => {
  const declaration = historicalFixture()
  const diagnostic = /^session\.checked-routes\.product \/routes\/0\/product\./u
  assert.throws(() => decodeSessionRoutes(JSON.stringify(declaration)), (error: Error) => diagnostic.test(error.message))
  assert.throws(() => generateService(description, {
    sessionRoutes: { declaration, bindings },
  }), (error: Error) => diagnostic.test(error.message))
})

test('checked generation rejects selected Casework while ordinary generation includes it', () => {
  const withCasework = { ...description, products: ['casework', 'documents'] }
  assert.throws(() => generateService(withCasework, {
    sessionRoutes: { declaration: fixture(), bindings },
  }), (error: Error) => /^session\.checked-routes\.product --products\./u.test(error.message))
  assert.match(generateService(withCasework), /casework: new CaseworkClient\(transport\)/u)
})

test('checked generation distinguishes omission from a supplied undefined option', () => {
  assert.match(generateService(description),
    /export function createRegistryClient\(options: PageClientOptions\): RegistryClient/u)
  assert.throws(() => generateService(description, { sessionRoutes: undefined }),
    /session\.checked-routes\.shape --session-routes/u)
  let reads = 0
  assert.throws(() => generateService(description, {
    get sessionRoutes() {
      reads++
      return { declaration: fixture(), bindings }
    },
  }), /session\.checked-routes\.shape --session-routes/u)
  assert.equal(reads, 0)
})

test('checked validation and rendering use one read of each register and product fact', () => {
  const options = { sessionRoutes: { declaration: fixture(), bindings } }
  const expected = generateService(description, options)
  const reads = { kind: 0, register: 0, authors: 0, documents: 0 }
  const products = ['documents']
  Object.defineProperty(products, 0, { get() { reads.documents++; return 'documents' } })
  const source = generateService({
    registers: {
      prior: description.registers.prior,
      intake: {
        get kind() { reads.kind++; return 'breg' as const },
        get register() { reads.register++; return description.registers.intake.register },
        get authorProfiles() { reads.authors++; return description.registers.intake.authorProfiles },
      },
    },
    products,
  }, options)
  assert.equal(source, expected)
  assert.deepEqual(reads, { kind: 1, register: 1, authors: 1, documents: 1 })
})

test('the checked page uses normal operations and joins each route once', async t => {
  const emitted = (declaration: unknown) => generateService(description, {
    sessionRoutes: { declaration, bindings },
    coreImport: new URL('../core.ts', import.meta.url).href,
    modulesImport: new URL('../generated/', import.meta.url).href,
    modulesExtension: '.ts',
    tasksImport: new URL('../tasks/index.ts', import.meta.url).href,
  })
  const directory = mkdtempSync(join(tmpdir(), 'registry-checked-client-'))
  t.after(() => rmSync(directory, { recursive: true }))
  const load = (name: string, source: string) => {
    const path = join(directory, name + '.mts')
    writeFileSync(path, source)
    return import(pathToFileURL(path).href)
  }
  const original = fixture()
  const initial = emitted(original)
  original.routes[0]!.prefix = '/api/files-next/'
  const updated = emitted(original)
  assert.equal(initial.replace('"/api/files/"', '"/api/files-next/"'), updated)
  assert.equal(initial.match(/function proposalsAs/g)?.length, 1)
  const { createRegistryClient, createRegistryServerClient } = await load('initial', initial)
  const moved = await load('updated', updated)

  const location = Object.getOwnPropertyDescriptor(globalThis, 'location')
  Object.defineProperty(globalThis, 'location', { value: { origin: 'https://app.example' }, configurable: true })
  t.after(() => {
    if (location) Object.defineProperty(globalThis, 'location', location)
    else Reflect.deleteProperty(globalThis, 'location')
  })
  const seen: { url: URL; headers: Headers; credentials: RequestCredentials | undefined }[] = []
  const fetch: typeof globalThis.fetch = async (url, init) => {
    seen.push({ url: new URL(String(url)), headers: new Headers(init?.headers), credentials: init?.credentials })
    return new Response(null, { status: 404 })
  }
  const page = createRegistryClient({ fetch })
  assert.ok(!Object.hasOwn(page, 'prior'))
  for (const options of [
    { token: undefined },
    Object.defineProperty({}, 'token', { value: undefined }),
    { baseUrl: 'https://app.example' },
    { registers: { intake: { routePrefix: undefined } } },
    { registers: { prior: {} } },
    { [Symbol('option')]: undefined },
    { get baseUrl() { return assert.fail('accessor ran') } },
  ]) {
    assert.throws(() => createRegistryClient(options), TypeError)
  }
  assert.throws(() => createRegistryClient({
    fetch, transport: 'private-network-plaintext', allowedPrivateCidrs: ['10.0.0.0/8'],
  }), TypeError)
  assert.equal(seen.length, 0)

  const refusal = (error: unknown) => error instanceof RegistryError && error.status === 404 && error.reason !== 'sign-in-expired'
  await assert.rejects(page.intake.call('records.facility.get', { path: { record_id: 'record' } }), refusal)
  await assert.rejects(page.intake.proposals.get('proposal'), refusal)
  await assert.rejects(page.documents.call('listDocuments'), refusal)
  await assert.rejects(page.documents.call('listDocumentGrants', { path: { documentId: 'document' } }), refusal)
  await assert.rejects(moved.createRegistryClient({ fetch }).documents.call('listDocuments'), refusal)
  assert.deepEqual(seen.map(call => call.url.pathname), [
    '/api/registry/v1/records/facilities/record', '/api/registry/v1/proposals/proposal',
    '/api/files/v1/documents', '/api/files/v1/documents/document/grants',
    '/api/files-next/v1/documents',
  ])
  for (const call of seen) {
    assert.equal(call.credentials, 'same-origin')
    assert.equal(call.headers.get('authorization'), null)
    assert.equal(call.headers.get('registry-client'), 'page')
  }
  const server = createRegistryServerClient({ baseUrl: 'https://product.example/direct', token: () => 'fixture', fetch })
  assert.ok(Object.hasOwn(server, 'prior'))
  await assert.rejects(server.intake.call('records.facility.get', { path: { record_id: 'record' } }), refusal)
  const direct = seen.at(-1)!
  assert.equal(direct.url.pathname, '/direct/v1/records/facilities/record')
  assert.equal(direct.headers.get('authorization'), 'Bearer fixture')
  assert.equal(direct.headers.get('registry-client'), null)
  assert.equal(direct.credentials, 'omit')

  const readFixture = (name: string): unknown =>
    JSON.parse(readFileSync(new URL('./fixtures/tasks/' + name + '.json', import.meta.url), 'utf8'))
  const uploads: string[] = []
  const upload: typeof globalThis.fetch = async (url, init) => {
    const path = new URL(String(url)).pathname
    uploads.push(path)
    if (init?.method === 'GET') return Response.json(readFixture('document-policies'))
    if (init?.method === 'POST') return Response.json(readFixture('document-reservation'), { status: 201 })
    assert.equal(init?.method, 'PUT')
    assert.equal(await new Response(init?.body).text(), 'hello world!')
    return Response.json(readFixture('document-pending'))
  }
  await createRegistryClient({ fetch: upload }).documents.upload(
    new Blob(['hello world!'], { type: 'application/pdf' }), { policy: 'licence-evidence' },
  )
  assert.deepEqual(uploads, [
    '/api/files/v1/document-policies', '/api/files/v1/documents',
    '/api/files/v1/uploads/0f8fad5b-d9cb-469f-a165-70867728950e/content',
  ])
})

test('CLI checked preflight reports safe errors and leaves existing outputs intact', t => {
  const root = mkdtempSync(join(tmpdir(), 'registry-checked-route-tests-'))
  t.after(() => rmSync(root, { recursive: true }))
  const declaration = join(root, 'private-marker.json')
  const output = join(root, 'service.ts')
  const register = join(root, 'service.intake.ts')
  writeFileSync(output, 'existing service')
  writeFileSync(register, 'existing register')
  const args = [
    fileURLToPath(new URL('../generate-project.ts', import.meta.url)),
    '--register', 'intake=' + root,
    '--session-route', 'intake=write', '--session-route', 'documents=store',
    '--output', output,
  ]
  const run = (extra: string[], status: number, code: string, position = '', products = 'documents') => {
    const result = spawnSync(process.execPath, [...args, '--products', products, ...extra], { encoding: 'utf8' })
    assert.equal(result.status, status, result.stderr)
    assert.equal(result.stdout, '')
    if (position) assert.ok(result.stderr.includes(' ' + position + '.'), result.stderr)
    assert.match(result.stderr, new RegExp('session[.]checked-routes[.]' + code + ' '))
    assert.ok(!result.stderr.includes('private-marker') && !result.stderr.includes(root))
    assert.equal(readFileSync(output, 'utf8'), 'existing service')
    assert.equal(readFileSync(register, 'utf8'), 'existing register')
  }
  run(['--session-routes'], 2, 'usage')
  run(['--session-routes', declaration], 1, 'unreadable')
  const directory = join(root, 'directory')
  mkdirSync(directory)
  run(['--session-routes', directory], 1, 'file-type')
  writeFileSync(declaration, Buffer.from([0xc3, 0x28]))
  run(['--session-routes', declaration], 1, 'utf8')
  writeFileSync(declaration, Buffer.alloc(1024 * 1024 + 1))
  run(['--session-routes', declaration], 1, 'size')
  writeFileSync(declaration, JSON.stringify(historicalFixture()))
  run(['--session-routes', declaration], 1, 'product', '/routes/0/product')
  writeFileSync(declaration, JSON.stringify(fixture()))
  run(['--session-routes', declaration], 1, 'product', '--products', 'casework,documents')
  run(['--session-routes', declaration, '--route-prefix', 'intake=/private-marker/'], 1, 'prefix-conflict')
})
