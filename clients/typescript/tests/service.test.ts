import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { registryClientHeader, RegistryError, Transport } from '../core.ts'
import { withRegistryMetadata } from '../tasks/index.ts'
import { Client as Facility } from '../generated/breg-facility.ts'
import { Client as Minimal } from '../generated/breg-minimal.ts'
import { Client as ListFixture } from './fixtures/breg-list.ts'
import { make } from './helpers.ts'
import { Client as Casework } from '../generated/casework.ts'
import { Client as Documents } from '../generated/documents.ts'
import { Client as DocumentGeneration } from '../generated/document-generation.ts'
import { Client as Flow } from '../generated/flow.ts'
import { Client as Notifications } from '../generated/notifications.ts'
import { Client as Oid4vci } from '../generated/evidence-oid4vci.ts'
import { Client as Evidence } from '../generated/evidence.ts'
import {
  createRegistryClient as createThree, createRegistryServerClient as createThreeServer,
} from '../generated/services/breg-facility-documents-casework-evidence.ts'
import {
  createRegistryClient as createAll, createRegistryServerClient as createAllServer,
} from '../generated/services/breg-facility-all-products.ts'
import {
  createRegistryClient as createMinimal, createRegistryServerClient as createMinimalServer,
} from '../generated/services/breg-minimal-casework.ts'
import { createRegistryClient as createTwo } from '../generated/services/two-registers.ts'
import { fileURLToPath } from 'node:url'
import { generateService, generateServiceFile } from '../generate-service.ts'
import { execFileSync } from 'node:child_process'
import { generateFile } from '../generate.ts'

const baseUrl = 'https://registry.example.org'
const hostile = { stub: true }

interface Seen { url: string; authorization: string | null; credentials: unknown; page: string | null }
function recording() {
  const seen: Seen[] = []
  const fetch: typeof globalThis.fetch = async (url, init) => {
    const headers = new Headers(init?.headers)
    seen.push({ url: String(url), authorization: headers.get('authorization'), credentials: init?.credentials,
      page: headers.get('Registry-Client') })
    return Response.json({})
  }
  return { seen, fetch }
}
const ignore = () => undefined

test('the page entry has no token member, in the type and at run time', () => {
  // @ts-expect-error a page client takes no token
  const typed = { baseUrl, token: () => 'fixture' } satisfies Parameters<typeof createThree>[0]
  assert.throws(() => createThree(typed), { name: 'TypeError', message: /token/u })
  assert.throws(() => createThree({ baseUrl, token: undefined } as never), { name: 'TypeError' })
})

test('the page entry sends no Authorization, the page header and same-origin cookies', async () => {
  const { seen, fetch } = recording()
  const registry = createThree({ baseUrl, fetch })
  await registry.facility.records_facility_listPage().catch(ignore)
  await registry.casework.call('health').catch(ignore)
  await registry.documents.call('health').catch(ignore)
  assert.equal(seen.length, 3)
  for (const call of seen) {
    assert.equal(call.authorization, null)
    assert.equal(call.credentials, 'same-origin')
    assert.equal(call.page, registryClientHeader.value)
  }
})

test('the page offers Booking and Document Store but no server-only product', () => {
  const page = createAll({ baseUrl })
  assert.ok(page.booking)
  assert.ok(page.documents)
  // @ts-expect-error Notifications is server-only
  assert.equal(page.notifications, undefined)
  // @ts-expect-error Document Generation is server-only
  assert.equal(page.documentGeneration, undefined)
})

test('the service keeps the two document products separate and uses product routes', async () => {
  const { seen, fetch } = recording()
  const server = createAllServer({ baseUrl, token: () => 'fixture', fetch })
  await server.booking.call('describeBooking').catch(ignore)
  await server.notifications.call('getReady').catch(ignore)
  await server.documentGeneration.call('getV1DocumentTypes').catch(ignore)
  await server.documents.call('listDocumentPolicies').catch(ignore)
  assert.deepEqual(seen.map(call => new URL(call.url).pathname),
    ['/v1/booking', '/ready', '/v1/document-types', '/v1/document-policies'])
  assert.ok(!('document_generation' in server) && !('document-generation' in server))
})

test('registryMetadata reads only a server register’s caller-filtered v2 summary', async () => {
  const page = createAll({ baseUrl })
  // @ts-expect-error Registry metadata is server-only
  assert.equal(page.facility.registryMetadata, undefined)
  const revision = 'sha256:' + 'a'.repeat(64)
  const record = { id: 'facility', route: 'facilities' }
  const action = { id: 'correct', display: { label: 'Correct' },
    execution: { mode: 'proposal', review: 'required', application: 'manual' } }
  const identity = { id: 'directory', version: '1.0', revision }
  const body = { ...identity, metadataVersion: '2', recordTypes: [{ ...record, readableFields: ['name'] }],
    actions: [{ ...action, inputs: ['name'] }], operations: [{ accessProfile: 'internal' }] }
  const seen: string[] = []
  const server = createAllServer({ baseUrl, token: () => 'server-fixture',
    registers: { facility: { routePrefix: '/facilities', profile: 'facility-reader' } },
    fetch: async (url, init) => {
      seen.push(init?.method + ' ' + url)
      assert.equal(new Headers(init?.headers).get('authorization'), 'Bearer server-fixture')
      return Response.json(body)
    } })
  const { data } = await server.facility.registryMetadata()
  assert.deepEqual(seen, ['GET ' + baseUrl + '/facilities/v1/registry?accessProfile=facility-reader'])
  assert.deepEqual(data, { ...identity, recordTypes: [record], actions: [action] })
})

test('registryMetadata preserves only validated BReg problems', async () => {
  const problem = {
    code: 'resource.not-found', type: 'https://id.registrystack.org/problems/registry-breg/resource/not-found',
    title: 'Not Found', status: 404, detail: 'The requested resource was not found.', traceId: '1'.repeat(32),
  }
  function read(body: unknown, media = 'application/problem+json') {
    return createMinimalServer({ baseUrl, token: () => 'server-fixture',
      fetch: async () => Response.json(body, { status: 404, headers: { 'Content-Type': media } }),
    }).directory.registryMetadata()
  }
  await assert.rejects(read(problem), { kind: 'refused', status: 404, problem })
  for (const [body, media] of [
    [{ ...problem, type: 'urn:other' }], [{ ...problem, status: 403 }], [{ code: problem.code }],
    [{ ...problem, detail: 'server-fixture' }], [problem, 'application/json'],
  ] as const) {
    await assert.rejects(read(body, media), (error: unknown) => {
      assert.ok(error instanceof RegistryError)
      assert.equal(error.status, 404)
      assert.equal(error.kind, 'unexpected')
      assert.equal(error.problem, undefined)
      return true
    })
  }
})

test('registryMetadata refuses malformed or reflected summaries and preserves read failures', async () => {
  const valid = { id: 'directory', version: '1', revision: 'sha256:' + '0'.repeat(64),
    metadataVersion: '2', recordTypes: [], operations: [] }
  function read(body: unknown, status = 200) {
    return createMinimalServer({ baseUrl, token: () => 'server-fixture',
      fetch: async () => Response.json(body, { status }) }).directory.registryMetadata()
  }
  assert.equal((await read(valid)).data.actions, undefined)
  for (const patch of [{ metadataVersion: '1' }, { revision: 'invalid' }, { recordTypes: [{ id: 'entry' }] },
    { actions: null }, { actions: [{ id: 'correct', display: {}, execution: { mode: 'unknown' } }] },
    { version: 'server-fixture' }]) {
    await assert.rejects(read({ ...valid, ...patch }), { kind: 'unexpected', reason: 'schema' })
  }
  const bounded = createMinimalServer({ baseUrl, token: () => 'server-fixture', fetch: async () => Response.json(valid) })
  await assert.rejects(bounded.directory.registryMetadata({ maxResponseBytes: 4 }), { reason: 'too-large' })
  await assert.rejects(read({}, 403), { status: 403 })
  await assert.rejects(read({}, 503), { kind: 'unreachable', status: 503 })
})

test('the server entry requires a token, in the type and at run time', () => {
  // @ts-expect-error a server client needs a token
  assert.throws(() => createThreeServer({ baseUrl }), { name: 'TypeError', message: /token/u })
  assert.throws(() => createThreeServer({ baseUrl, token: 'fixture' } as never), { name: 'TypeError' })
})

test('the server entry sends the bearer, omits cookies and does not send the page header', async () => {
  const { seen, fetch } = recording()
  const registry = createThreeServer({ baseUrl, token: async () => 'fixture', fetch })
  await registry.casework.call('health').catch(ignore)
  assert.deepEqual(seen.map(({ authorization, credentials, page }) => ({ authorization, credentials, page })),
    [{ authorization: 'Bearer fixture', credentials: 'omit', page: null }])
})

test('the server entry refuses to construct where a document exists', () => {
  Object.defineProperty(globalThis, 'document', { value: hostile, configurable: true })
  try {
    for (const ServerClient of [DocumentGeneration, Flow, Notifications, Oid4vci]) {
      assert.throws(() => new ServerClient(new Transport({ baseUrl })), /server/u)
    }
    assert.throws(() => withRegistryMetadata({ register: {}, scoped: new Transport({ baseUrl }) }, Minimal.registryMetadataProblems), /server/u)
    assert.throws(() => createThreeServer({ baseUrl, token: () => 'fixture' }), (error: unknown) =>
      error instanceof TypeError && error.message === 'A server client cannot run in a page, so use createRegistryClient in a page.')
  } finally {
    Reflect.deleteProperty(globalThis, 'document')
  }
  createThreeServer({ baseUrl, token: () => 'fixture' })
})

test('the server entry offers every installed product', () => {
  const registry = createAllServer({ baseUrl, token: () => 'fixture' })
  for (const product of ['casework', 'documents', 'evidence', 'booking', 'notifications', 'documentGeneration']) {
    assert.equal(typeof (registry as unknown as Record<string, { call?: unknown }>)[product]?.call, 'function', product)
  }
  assert.ok(!('coordinator' in registry))
  assert.ok(registry.casework instanceof Casework)
  assert.ok(registry.facility instanceof Facility)
  assert.equal(typeof registry.facility.proposals.get, 'function')
})

test('only the installed products are present', () => {
  const registry = createThreeServer({ baseUrl, token: () => 'fixture' })
  assert.ok(registry.evidence instanceof Evidence)
  assert.equal(typeof registry.documents.call, 'function')
  assert.ok(!('booking' in registry) && !('notifications' in registry) && !('documentGeneration' in registry))
})

test('modules of one service share one transport: one token call and one base URL per request', async () => {
  const { seen, fetch } = recording()
  let asked = 0
  const registry = createThreeServer({ baseUrl, token: () => { asked++; return 'fixture' }, fetch })
  await registry.facility.records_facility_listPage().catch(ignore)
  await registry.casework.call('health').catch(ignore)
  await registry.documents.call('health').catch(ignore)
  await registry.evidence.call('getEvidenceJwks').catch(ignore)
  assert.equal(asked, 4)
  assert.equal(seen.length, 4)
  assert.ok(seen.every(call => call.url.startsWith(baseUrl + '/')))
})

test('a product module exports its Client and no factory', () => {
  for (const file of readdirSync(new URL('../generated/', import.meta.url)).filter(name => name.endsWith('.ts'))) {
    const source = readFileSync(new URL('../generated/' + file, import.meta.url), 'utf8')
    assert.match(source, /^export class Client \{$/mu, file)
    assert.doesNotMatch(source, /createRegistry(Server)?Client/u, file)
    assert.match(source, file.startsWith('breg-') ? /constructor\(transport: Pick<Transport/u : /constructor\(transport: Transport\)/u, file)
  }
})

const description = (register: string, products: string[] = [], authorProfiles?: string[]) =>
  ({ registers: { facility: { register, authorProfiles } }, products })

test('the generator refuses unknown products and a register that is not a BReg module', () => {
  for (const product of ['bogus', 'coordinator']) {
    assert.throws(() => generateService(description('breg-facility', [product])), /Unknown product/u)
  }
  assert.throws(() => generateService(description('casework')), /register/u)
  assert.throws(() => generateService(description('breg-facility', ['casework', 'casework'])), /twice/u)
})

test('service generation imports the hyphenated product and exposes its camel case field only on servers', () => {
  const description = {
    registers: { directory: { register: 'breg-minimal', authorProfiles: ['directory-editor'] } },
    products: ['documents', 'booking', 'document-generation', 'flow', 'notifications'],
  }
  const service = generateService(description)
  assert.match(service, /import \{ Client as DocumentGenerationClient \} from "@registrystack\/client\/products\/document-generation"/u)
  assert.match(service, /documentGeneration: new DocumentGenerationClient\(transport\)/u)
  const page = generateService(description, { entry: 'preview-page' })
  assert.match(page, /PageClient as FlowPageClient/u)
  assert.match(page, /flow: new FlowPageClient\(transport\)/u)
  assert.doesNotMatch(page, /products\/(document-generation|notifications)/u)
})

test('the generator is deterministic and attaches the helpers when installed', () => {
  const service = description('breg-facility', ['casework', 'documents'], ['facility-correction-author'])
  const output = generateService(service)
  assert.equal(generateService(service), output)
  assert.match(output, /proposalCommands/u)
  assert.match(output, /documentCommands/u)
  assert.doesNotMatch(generateService({ ...service, products: ['casework'] }), /documentCommands/u)
})

test('a page client attaches the review task commands to Casework, and a server client does not', async () => {
  const { seen, fetch } = recording()
  const page = createThree({ baseUrl, fetch })
  assert.ok(page.casework instanceof Casework)
  assert.equal(typeof page.casework.reviews.inbox, 'function')
  await page.casework.reviews.get('task-1').catch(ignore)
  assert.equal(new URL(seen[0]!.url).pathname, '/v1/review-tasks/task-1')
  assert.equal(seen[0]!.authorization, null)
  assert.equal(seen[0]!.page, registryClientHeader.value)
  const server = createThreeServer({ baseUrl, token: () => 'fixture' })
  assert.ok(server.casework instanceof Casework)
  assert.ok(!('reviews' in server.casework))
  // @ts-expect-error the review task commands are page helpers
  void server.casework.reviews
  assert.match(generateService(description('breg-facility', ['casework'], ['facility-correction-author'])), /caseworkCommands/u)
  assert.doesNotMatch(generateService(description('breg-facility', ['documents'], ['facility-correction-author'])), /caseworkCommands/u)
})

test('a page client refuses a source credential or source profile header before sending, and a server client sends it', async () => {
  const { seen, fetch } = recording()
  const page = createThree({ baseUrl, fetch })
  const read = { path: { taskId: 'task-1' } }
  for (const name of ['Registry-Source-Authorization', 'registry-source-profile', 'REGISTRY-SOURCE-PROFILE', 'registry-Source-authorization']) {
    const headers = { [name]: 'value' } as Record<string, string>
    await assert.rejects(page.casework.call('getReviewTask', { ...read, headers }), (error: unknown) =>
      error instanceof TypeError && error.message === 'A page client cannot send ' + name
        + '. Casework source access is configured on the server.', name)
  }
  assert.equal(seen.length, 0)
  const sent: Headers[] = []
  const server = createThreeServer({ baseUrl, token: () => 'fixture', fetch: async (_url, init) => {
    sent.push(new Headers(init?.headers))
    return Response.json({})
  } })
  await server.casework.call('getReviewTask', { ...read, headers: { 'registry-source-authorization': 'Bearer source', 'registry-source-profile': 'reviewer' } }).catch(ignore)
  assert.equal(sent[0]?.get('registry-source-authorization'), 'Bearer source')
  assert.equal(sent[0]?.get('registry-source-profile'), 'reviewer')
})

test('a register that uses Proposals needs an author profile', () => {
  for (const register of ['breg-facility', 'breg-minimal']) {
    assert.throws(() => generateService(description(register)), error =>
      error instanceof Error && /The register facility has Proposals.*authorProfiles/u.test(error.message))
  }
})

test('a single author profile preserves the committed example output', () => {
  const output = generateService(description('breg-facility', ['documents', 'casework', 'evidence'], ['facility-correction-author']), {
    coreImport: '../../core.ts', tasksImport: '../../tasks/index.ts', modulesImport: '../', modulesExtension: '.ts',
  })
  assert.equal(output, readFileSync(new URL('../generated/services/breg-facility-documents-casework-evidence.ts', import.meta.url), 'utf8'))
})

test('a profile without Proposal start is refused', () => {
  const author = 'facility-correction-author'
  const reader = 'facility-correction-applier'
  assert.throws(() => generateService(description('breg-facility', [], [author, reader])),
    /facility-correction-applier.*start.*facility-correction-author/u)
})

test('a register with Proposal reads but no starts refuses a declared author profile', t => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'register-source-')))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const source = join(directory, 'breg-quiet.ts')
  writeFileSync(source, '  "proposals.get": { input: CallOptions & { query?: { "accessProfile"?: "quiet-author" } } }\n')
  assert.throws(() => generateService(description('breg-quiet'), { registers: { facility: { source } } }), /authorProfile/u)
  assert.throws(() => generateService(description('breg-quiet', [], ['quiet-author']),
    { registers: { facility: { source } } }), /quiet-author.*start.*none/u)
})

test('generated Proposal commands infer attachment slots for one Action and narrow multiple Actions', t => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'service-proposal-slots-')))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const source = join(directory, 'breg-facility.ts')
  const openapi = join(directory, 'openapi.json')
  const service = join(directory, 'service.ts')
  const root = fileURLToPath(new URL('../', import.meta.url))
  const contract = JSON.parse(readFileSync(new URL('../../../products/breg/generated/facility/generated/openapi.json', import.meta.url), 'utf8'))
  const settings = {
    registers: { facility: { source, import: './breg-facility.ts' } }, coreImport: relative(directory, join(root, 'core.ts')),
    tasksImport: relative(directory, join(root, 'tasks/index.ts')),
  }
  const factory = description('breg-facility', [], ['facility-correction-author'])
  delete contract.paths['/v1/actions/deactivate-facility/proposals']
  writeFileSync(openapi, JSON.stringify(contract))
  generateFile(openapi, source, false, true, [], true)
  generateServiceFile(factory, service, false, settings)
  const compile = join(directory, 'example.ts')
  writeFileSync(compile, `
import { createRegistryClient as createSingle, type FacilityProposal } from './service.ts'
// @ts-expect-error generated services expose the member type, not a wide Proposal
import type { Proposal } from './service.ts'
import { createRegistryClient as createMultiple } from ${JSON.stringify(relative(directory, join(root, 'generated/services/breg-facility-documents-casework-evidence.ts')))}
const single = createSingle({ baseUrl: '/registry' }).facility.proposals
const multiple = createMultiple({ baseUrl: '/registry' }).facility.proposals
async function check(id: string, file: Blob) {
  const found = await single.get(id)
  await single.attach(found, 'supporting-document', file)
  const { items } = await single.list()
  for (const proposal of items) {
    const row: FacilityProposal = proposal
    await single.attach(row, 'supporting-document', file)
    await single.resubmit(row, { files: { 'supporting-document': file } })
    // @ts-expect-error this slot was never declared
    await single.attach(proposal, 'unknown-slot', file)
  }
  const proposal = await multiple.get(id)
  // @ts-expect-error the slot is not declared on every Action
  await multiple.attach(proposal, 'supporting-document', file)
  // @ts-expect-error the slot is not declared on every Action
  await multiple.resubmit(proposal, { files: { 'supporting-document': file } })
  if (proposal.actionId === 'correct-address') {
    await multiple.attach(proposal, 'supporting-document', file)
    await multiple.resubmit(proposal, { files: { 'supporting-document': file } })
  }
}
`)
  execFileSync(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '--strict', '--noEmit',
    '--allowImportingTsExtensions', '--target', 'ES2023', '--module', 'NodeNext',
    '--typeRoots', join(root, 'node_modules/@types'), compile], { stdio: 'inherit' })
})

test('generated author profiles have separate queues, send their own profiles and compile the README example', { timeout: 60_000 }, async t => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'service-authors-')))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const source = join(directory, 'breg-facility.ts')
  const openapi = join(directory, 'openapi.json')
  const service = join(directory, 'service.ts')
  const root = fileURLToPath(new URL('../', import.meta.url))
  const contract = JSON.parse(readFileSync(new URL('../../../products/breg/generated/facility/generated/openapi.json', import.meta.url), 'utf8'))
  const first = 'facility-correction-author'
  const second = 'facility-correction-applier'
  // The real fixture's applier can read Proposals. Give it start authority in this synthetic register.
  contract.paths['/v1/actions/correct-address/proposals'].post['x-registry-accessProfiles'].push(second)
  writeFileSync(openapi, JSON.stringify(contract))
  generateFile(openapi, source, false, true, [], true)
  generateServiceFile(description('breg-facility', [], [first, second]), service, false, {
    registers: { facility: { source } }, coreImport: relative(directory, join(root, 'core.ts')),
    tasksImport: relative(directory, join(root, 'tasks/index.ts')), modulesImport: './', modulesExtension: '.ts',
  })

  const readme = readFileSync(join(root, 'README.md'), 'utf8')
  const example = /### Several Proposal author profiles[\s\S]*?```ts\n([\s\S]*?)```/u.exec(readme)?.[1]
  assert.ok(example)
  const compile = join(directory, 'example.ts')
  writeFileSync(compile, example + `
registry.facility.proposalsAs('${first}')
// @ts-expect-error this profile was never declared
registry.facility.proposalsAs('facility-reader')
// @ts-expect-error this Action was never declared
registry.facility.proposalsAs('${second}').start('unknown-action', {})
`)
  execFileSync(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '--strict', '--noEmit',
    '--allowImportingTsExtensions', '--target', 'ES2023', '--module', 'NodeNext',
    '--typeRoots', join(root, 'node_modules/@types'), compile])

  const { createRegistryClient, createRegistryServerClient } = await import(service)
  const doc = JSON.parse(readFileSync(new URL('./fixtures/tasks/proposal-draft-optional.json', import.meta.url), 'utf8'))
  for (const create of [createRegistryClient, createRegistryServerClient]) {
    const reads: string[] = []
    const starts: string[] = []
    const writes: string[] = []
    let releaseWrite!: () => void
    let signalFirstWrite!: () => void
    const blocked = new Promise<void>(resolve => { releaseWrite = resolve })
    const firstWrite = new Promise<void>(resolve => { signalFirstWrite = resolve })
    const registry = create({ baseUrl, ...(create === createRegistryClient ? {} : { token: () => 'fixture' }), fetch: async (url: string | URL, init: RequestInit) => {
      const target = new URL(url)
      const profile = target.searchParams.get('accessProfile')!
      if (target.pathname.endsWith('/edit')) {
        writes.push(JSON.parse(String(init.body)).input.addressLine)
        if (writes.length === 1) {
          signalFirstWrite()
          await blocked
        }
      } else if (target.pathname.startsWith('/v1/actions/')) {
        starts.push(profile)
        return Response.json(doc, { status: 201 })
      } else {
        reads.push(profile)
      }
      return Response.json(doc)
    } })
    assert.equal(registry.facility.proposalsAs(first), registry.facility.proposals)
    assert.equal(registry.facility.proposalsAs(second), registry.facility.proposalsAs(second))
    assert.notEqual(registry.facility.proposalsAs(second), registry.facility.proposals)
    const input = { facilityId: '295068a7-7ce1-4987-ac95-242545af5076', addressLine: '123 Main Street' }
    const a = await registry.facility.proposals.start('correct-address', input)
    const b = await registry.facility.proposalsAs(second).start('correct-address', input)
    assert.deepEqual(starts, [first, second])
    assert.deepEqual(reads, [first, second])
    const one = registry.facility.proposals.edit(a, { addressLine: 'first' })
    await firstWrite
    const two = registry.facility.proposalsAs(first).edit(a, { addressLine: 'queued' })
    try {
      await registry.facility.proposalsAs(second).edit(b, { addressLine: 'independent' })
      assert.deepEqual(writes, ['first', 'independent'])
    } finally {
      releaseWrite()
      await Promise.all([one, two])
    }
    assert.deepEqual(writes, ['first', 'independent', 'queued'])
    assert.deepEqual(reads, [first, second, second, first, first])
  }
})

test('a register with no Proposal operations needs no author profile and attaches no proposals', () => {
  const output = generateService(description('breg-list', ['documents']),
    { registers: { facility: { source: fileURLToPath(new URL('./fixtures/breg-list.ts', import.meta.url)) } } })
  assert.doesNotMatch(output, /proposalCommands|proposals:/u)
  assert.match(output, /documentCommands/u)
})

test('every example author profile is one its generated register accepts on every Proposal read', () => {
  const files = readdirSync(new URL('../generated/services/', import.meta.url)).filter(name => name.endsWith('.ts'))
  assert.ok(files.length >= 3)
  for (const file of files) {
    const service = readFileSync(new URL('../generated/services/' + file, import.meta.url), 'utf8')
    const modules = [...service.matchAll(/Client as Register\d+.*from "\.\.\/(breg-[a-z0-9-]+)\.ts"/gu)]
    const profiles = [...service.matchAll(/proposals: proposalsAs\("([^"]+)"\)/gu)]
    assert.equal(modules.length, profiles.length, file)
    for (const [index, match] of modules.entries()) {
      const module = match[1]!
      const profile = profiles[index]![1]!
      const register = readFileSync(new URL(`../generated/${module}.ts`, import.meta.url), 'utf8')
      for (const operation of ['proposals.get', 'proposals.list']) {
        const line = register.split('\n').find(row => row.startsWith(`  "${operation}": `))
        assert.ok(line, operation)
        const accepted = /"accessProfile"\??: ([^;}]+)/u.exec(line)![1]!
        assert.ok(accepted.split('|').map(item => item.trim().replaceAll('"', '')).includes(profile), `${file} ${operation} accepts ${accepted}`)
      }
    }
  }
})

test('both entries attach the task helpers: proposals under the author profile, documents with its typed calls', async () => {
  for (const create of [createThree, options => createThreeServer({ ...options, token: () => 'fixture' })] satisfies
    Array<(options: Parameters<typeof createThree>[0]) => { facility: { proposals: { get(id: string): Promise<unknown> } }; documents: { upload: unknown; call: unknown } }>) {
    const { seen, fetch } = recording()
    const registry = create({ baseUrl, fetch })
    assert.equal(typeof registry.documents.upload, 'function')
    assert.equal(typeof registry.documents.call, 'function')
    await registry.facility.proposals.get('prop-1').catch(ignore)
    await registry.documents.call('health').catch(ignore)
    const sent = new URL(seen[0]!.url)
    assert.equal(sent.pathname, '/v1/proposals/prop-1')
    assert.equal(sent.searchParams.get('accessProfile'), 'facility-correction-author')
  }
})

test('a service without the Document Store has no documents member, in the type and at run time', () => {
  for (const registry of [createMinimal({ baseUrl }), createMinimalServer({ baseUrl, token: () => 'fixture' })]) {
    assert.ok(!('documents' in registry))
    assert.equal(typeof registry.directory.proposals.start, 'function')
    assert.equal(typeof registry.casework.call, 'function')
    // @ts-expect-error this service does not install the Document Store
    void registry.documents
  }
})

// Type-checked by `npm run check:types`, never called: each service's object is typed to its
// register's operations and its installed products.
export function typedToItsOwnService(): void {
  const registry = createThreeServer({ baseUrl, token: () => 'fixture' })
  void registry.facility.records_facility_listPage()
  // @ts-expect-error the facility registry has no contact records
  void registry.facility.records_contact_listPage()
  // @ts-expect-error this service does not install Booking
  void registry.booking
}

test('both service entries supply the default profile only on routes that declare it', async () => {
  for (const create of [createThree, options => createThreeServer({ ...options, token: () => 'fixture' })] satisfies
    Array<(options: Parameters<typeof createThree>[0]) => { facility: Pick<Facility, 'call' | 'list' | 'read' | 'records_facility_listPage'>; casework: Casework }>) {
    const { seen, fetch } = recording()
    const profile = 'facility-correction-author'
    const registry = create({ baseUrl, fetch, profile })
    await registry.facility.call('proposals.list').catch(ignore)
    await registry.facility.call('proposals.list', { query: { accessProfile: 'facility-correction-applier' } }).catch(ignore)
    await registry.casework.call('health').catch(ignore)
    const reader = create({ baseUrl, fetch, profile: 'facility-reader' })
    await reader.facility.list('facility').catch(ignore)
    await reader.facility.read('facility', '00000000-0000-4000-8000-000000000001').catch(ignore)
    await reader.facility.records_facility_listPage({}, 'cursor').catch(ignore)
    assert.deepEqual(seen.map(({ url }) => new URL(url).searchParams.get('accessProfile')),
      [profile, 'facility-correction-applier', null, 'facility-reader', 'facility-reader', 'facility-reader'])
  }
})

for (const withAdapter of [false, true]) {
  test('both service entries scope the single BReg profile with ' + (withAdapter ? 'an Adapter member' : 'only a BReg member'), async t => {
    type ProfileMembers = Pick<ReturnType<typeof createAllServer>, 'casework' | 'booking'>
      & Pick<ReturnType<typeof createAll>, 'facility'>
    let page: (options: Parameters<typeof createAll>[0]) => ProfileMembers = createAll
    let server: (options: Parameters<typeof createAllServer>[0]) => ProfileMembers = createAllServer
    if (withAdapter) {
      const directory = realpathSync(mkdtempSync(join(tmpdir(), 'service-profile-')))
      t.after(() => rmSync(directory, { recursive: true, force: true }))
      const root = fileURLToPath(new URL('../', import.meta.url))
      const output = join(directory, 'service.ts')
      generateServiceFile({
        registers: {
          tracker: { register: 'adapter-dhis2-tracker', kind: 'adapter' },
          facility: { register: 'breg-facility', authorProfiles: ['facility-correction-author'] },
        },
        products: ['casework', 'booking'],
      }, output, false, {
        coreImport: join(root, 'core.ts'),
        modulesImport: join(root, 'generated') + '/',
        modulesExtension: '.ts',
        tasksImport: join(root, 'tasks/index.ts'),
      })
      const generated = await import(output)
      page = generated.createRegistryClient
      server = generated.createRegistryServerClient
    }

    for (const create of [page, (options: Parameters<typeof page>[0]) => server({ ...options, token: () => 'fixture' })]) {
      const { seen, fetch } = recording()
      const profile = 'facility-correction-author'
      const registry = create({ baseUrl, fetch, profile })
      const memberOverride = create({ baseUrl, fetch, profile, registers: {
        facility: { routePrefix: '/facilities', profile: 'facility-correction-applier' },
      } })
      const noDefault = create({ baseUrl, fetch })
      const release = { path: { taskId: 'task-1' }, headers: { 'If-Match': '"revision-1"' } }
      const query = {
        service: 'service-1', location: 'location-1',
        start: '2026-01-01T00:00:00Z', end: '2026-01-02T00:00:00Z', timeBasis: 'displayed',
      } as const

      await registry.facility.call('proposals.list').catch(ignore)
      await memberOverride.facility.call('proposals.list').catch(ignore)
      await memberOverride.facility.call('proposals.list', { query: { accessProfile: profile } }).catch(ignore)
      await noDefault.facility.call('proposals.list').catch(ignore)
      await registry.casework.call('describeCasework').catch(ignore)
      await registry.casework.call('releaseReviewTask', release).catch(ignore)
      await registry.casework.call('releaseReviewTask', { ...release, query: { accessProfile: 'reviewer' } }).catch(ignore)
      await registry.booking.call('listOperationalAppointments', { query }).catch(ignore)
      await registry.booking.call('listOperationalAppointments', { query: { ...query, accessProfile: 'scheduler' } }).catch(ignore)

      assert.deepEqual(seen.map(({ url }) => {
        const target = new URL(url)
        return [target.pathname, target.searchParams.get('accessProfile')]
      }), [
        ['/v1/proposals', profile],
        ['/facilities/v1/proposals', 'facility-correction-applier'],
        ['/facilities/v1/proposals', profile],
        ['/v1/proposals', null],
        ['/v1/casework', null],
        ['/v1/review-tasks/task-1/release', null],
        ['/v1/review-tasks/task-1/release', 'reviewer'],
        ['/v1/operational/appointments', null],
        ['/v1/operational/appointments', 'scheduler'],
      ])
    }
  })
}

test('a route that requires an access profile refuses locally when neither the call nor the client names one', async () => {
  const refusal = { name: 'TypeError', message: 'This call needs an access profile' }
  const { seen: requiredSeen, fetch: requiredFetch } = recording()
  const requiredClient = make(ListFixture, { baseUrl, fetch: requiredFetch, token: () => 'fixture' })
  await assert.rejects(requiredClient.call('records.permit.list'), refusal)
  await assert.rejects(requiredClient.call('records.permit.list', { query: {} }), refusal)
  assert.equal(requiredSeen.length, 0)
  await requiredClient.call('records.permit.list', { query: { accessProfile: 'permit-clerk' } }).catch(ignore)
  assert.deepEqual(requiredSeen.map(({ url }) => new URL(url).searchParams.get('accessProfile')), ['permit-clerk'])

  // BReg routes declare accessProfile optional so the server can select by fit when omitted.
  for (const create of [createThree, options => createThreeServer({ ...options, token: () => 'fixture' })] satisfies
    Array<(options: Parameters<typeof createThree>[0]) => { facility: Pick<Facility, 'call'> }>) {
    const { seen, fetch } = recording()
    const registry = create({ baseUrl, fetch })
    await registry.facility.call('proposals.list').catch(ignore)
    await registry.facility.call('proposals.get', { path: { proposal_id: 'p' } }).catch(ignore)
    await registry.facility.call('proposals.list', { query: {} }).catch(ignore)
    await registry.facility.call('records.facility.list').catch(ignore)
    await registry.facility.call('proposals.list', { query: { accessProfile: 'facility-correction-applier' } }).catch(ignore)
    assert.deepEqual(seen.map(({ url }) => new URL(url).searchParams.get('accessProfile')),
      [null, null, null, null, 'facility-correction-applier'])
  }
})

test('invoke and targetConditions send the default profile and let the call override it', async () => {
  const seen: string[] = []
  const fetch: typeof globalThis.fetch = async url => { seen.push(String(new URL(String(url)).searchParams.get('accessProfile'))); return Response.json({}) }
  const input = { contactId: '00000000-0000-4000-8000-000000000001', email: 'alice@example.org' }
  const preconditions = { contactId: { ifMatch: '"1"' } }
  const withDefault = make(Minimal, { baseUrl, fetch, token: () => 'fixture', profile: 'directory-editor' })
  await withDefault.invoke('update-contact-email', input, { preconditions }).catch(ignore)
  await withDefault.targetConditions('update-contact-email', { contactId: input.contactId }).catch(ignore)
  await withDefault.invoke('update-contact-email', input, { preconditions, accessProfile: 'other-editor' as never }).catch(ignore)
  await make(Minimal, { baseUrl, fetch, token: () => 'fixture' }).invoke('update-contact-email', input, { preconditions }).catch(ignore)
  assert.deepEqual(seen, ['directory-editor', 'directory-editor', 'other-editor', 'null'])
})

test('OID4VCI is available only in the server entry of a service that installs it', () => {
  const page = createAll({ baseUrl })
  // @ts-expect-error credential offers are served only by the server entry
  assert.equal(page.oid4vci, undefined)
  assert.ok(!('oid4vci' in page))
  const server = createAllServer({ baseUrl, token: () => 'fixture' })
  assert.equal(typeof server.oid4vci.call, 'function')
  assert.ok(!('oid4vci' in createThreeServer({ baseUrl, token: () => 'fixture' })))
})

test('generation refuses colliding register member names', () => {
  for (const member of ['casework', 'oid4vci', 'booking', 'notifications', 'flow', 'document-generation', 'documentGeneration', 'constructor', '__proto__']) {
    assert.throws(() => generateService({
      registers: { [member]: { register: 'breg-minimal' } }, products: [],
    }), new RegExp(member))
  }
})

test('each of several Casework projects is reached only on its own path', async t => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'service-offices-')))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const root = fileURLToPath(new URL('../', import.meta.url))
  const output = join(directory, 'service.ts')
  const settings = {
    coreImport: join(root, 'core.ts'), modulesImport: join(root, 'generated') + '/',
    modulesExtension: '.ts', tasksImport: join(root, 'tasks/index.ts'),
  }
  const registers = { facility: { register: 'breg-facility', authorProfiles: ['facility-correction-author'] } }
  generateServiceFile({ registers, products: [], caseworkProjects: ['permits', 'appeals'] }, output, false, settings)
  const generated = await import(output)
  for (const [create, extra] of [
    [generated.createRegistryClient, {}],
    [generated.createRegistryServerClient, { token: () => 'fixture' }],
  ] as const) {
    const { seen, fetch } = recording()
    const caseworkProjects = { permits: { routePrefix: '/registry/permits' }, appeals: { routePrefix: '/registry/appeals/' } }
    const registry = create({ baseUrl, fetch, caseworkProjects, ...extra })
    assert.equal(registry.casework, undefined)
    await registry.permits.call('describeCasework').catch(ignore)
    await registry.appeals.call('describeCasework').catch(ignore)
    assert.deepEqual(seen.map(({ url }) => new URL(url).pathname), ['/registry/permits/v1/casework', '/registry/appeals/v1/casework'])
    // A missing, partial or shared path never selects another office.
    assert.throws(() => create({ baseUrl, fetch, ...extra }), /caseworkProjects\.permits\.routePrefix/u)
    assert.throws(() => create({ baseUrl, fetch, ...extra, caseworkProjects: { permits: { routePrefix: '/one' } } }),
      /caseworkProjects\.appeals\.routePrefix/u)
    assert.throws(() => create({ baseUrl, fetch, ...extra,
      caseworkProjects: { permits: { routePrefix: '/one' }, appeals: { routePrefix: '/one/' } } }), /its own routePrefix/u)
  }
  const page = generated.createRegistryClient({ baseUrl,
    caseworkProjects: { permits: { routePrefix: '/a' }, appeals: { routePrefix: '/b' } } })
  assert.equal(typeof page.permits.reviews, 'object')

  for (const [projects, products, message] of [
    [['permits'], [], /Name each of several/u],
    [['permits', 'appeals'], ['casework'], /Name each of several/u],
    [['permits', 'permits'], [], /named twice/u],
    [['permits', 'facility'], [], /named twice/u],
    [['permits', 'casework'], [], /clashes with product casework/u],
  ] as const) {
    assert.throws(() => generateService({ registers, products, caseworkProjects: projects }, settings), message)
  }

  execFileSync(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '--noEmit', '--strict', '--target', 'es2024',
    '--module', 'nodenext', '--moduleResolution', 'nodenext', '--lib', 'es2024,dom,dom.iterable,esnext', '--skipLibCheck',
    '--allowImportingTsExtensions', '--types', 'node', '--typeRoots', join(root, 'node_modules/@types'), output], { cwd: root })
})

test('two register members route independently beside shared products', async () => {
  const { seen, fetch } = recording()
  const registry = createTwo({ baseUrl: baseUrl + '/gateway', fetch, registers: {
    directory: { routePrefix: '/contacts', profile: 'directory-editor' },
  } })
  await registry.facility.proposals.get('one').catch(ignore)
  await registry.directory.proposals.get('two').catch(ignore)
  await registry.casework.call('health').catch(ignore)
  assert.deepEqual(seen.map(({ url }) => url), [
    baseUrl + '/gateway/facilities/v1/proposals/one?accessProfile=facility-correction-author',
    baseUrl + '/gateway/contacts/v1/proposals/two?accessProfile=directory-editor',
    baseUrl + '/gateway/health',
  ])
  assert.throws(() => createTwo({ baseUrl, registers: { directory: { routePrefix: '//other.example' } } }), TypeError)
})

export function registerMemberTypes(registry: ReturnType<typeof createTwo>) {
  // @ts-expect-error register operations live on a named member
  void registry.call
  // @ts-expect-error the contact operation belongs to directory
  void registry.facility.call('records.contact.list')
  // @ts-expect-error the facility author belongs to facility
  void registry.directory.proposalsAs('facility-correction-author')
  // @ts-expect-error this Proposal Action belongs to facility
  void registry.directory.proposals.start('correct-address', {})
}
