import assert from 'node:assert/strict'
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createRequire, registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { RegistryError } from '../../../clients/typescript/core.ts'
import { fakeContext } from '../../../clients/typescript/functions/testing.ts'
import { stageGuardianPreview } from './service-preview-guardian.mjs'
import {
  browserGuardianProbe, startGuardian,
} from './service-preview-session-probes.mjs'

const { parse: parseYaml } = createRequire(new URL('../../../clients/typescript/package.json', import.meta.url))('yaml')

// The reader names the issuer of its own token as the one the citizen signs in with.
const readerToken = `header.${Buffer.from(JSON.stringify({ iss: 'https://identity.example.test' })).toString('base64url')}.signature`

async function stage(t, project) {
  if (!project) {
    project = await mkdtemp(join(tmpdir(), 'guardian-preview-'))
    t.after(() => rm(project, { recursive: true }))
  }
  // Only the archive copy and lock pin run offline. No install or unpack.
  const path = new URL('../../../clients/typescript/package.json', import.meta.url)
  const { version, dependencies } = JSON.parse(await readFile(path, 'utf8'))
  await stageGuardianPreview(project, { path, version, dependencies, integrity: 'fixture' })
  return project
}

let sharedStaged
let sharedStagedDir
function stagedPreview() {
  return (sharedStaged ??= (async () => {
    const project = await mkdtemp(join(tmpdir(), 'guardian-preview-'))
    sharedStagedDir = project
    await stage(null, project)
    const read = name => readFile(join(project, name), 'utf8')
    const [register, documents, service, dev] = await Promise.all([
      read('registry/registry.yaml'),
      read('documents/documents.yaml'),
      read('service.yaml'),
      read('dev.yaml'),
    ])
    const [sourceRegister, starterService, starterDev] = (await Promise.all([
      readFile(new URL('../../breg/examples/guardian-for-child/registry.yaml', import.meta.url), 'utf8'),
      readFile(new URL('../../documents/examples/development-starter/service.yaml', import.meta.url), 'utf8'),
      readFile(new URL('../../documents/examples/development-starter/dev.yaml', import.meta.url), 'utf8'),
    ])).map(text => parseYaml(text))
    return {
      project,
      read,
      text: { register, documents, service, dev },
      yaml: {
        register: parseYaml(register),
        service: parseYaml(service),
        dev: parseYaml(dev),
        sourceRegister,
        starterService,
        starterDev,
      },
    }
  })())
}

after(async () => {
  if (sharedStagedDir) await rm(sharedStagedDir, { recursive: true, force: true })
})

test('the guardian preview binds native projects and journeys with only a direct parties list GET', async () => {
  const { project, read, text: { register, documents, service, dev } } = await stagedPreview()
  for (const [target, source] of [
    ['registry/tests/journeys.yaml', '../../breg/examples/guardian-for-child/tests/journeys.yaml'],
    ['dev-journeys.yaml', '../../documents/examples/development-starter/dev-journeys.yaml'],
  ]) {
    assert.equal(await read(target), await readFile(new URL(source, import.meta.url), 'utf8'))
  }
  assert.match(register, /\n  id: guardian-for-child\n/u)
  assert.ok(register.includes(`
  checker:
    actorKind: service
    principalClaim: sub
    requesterClients: [check-client]
    requiredScopes: [mandates:verify]
    permissions:
      mandateChecks: [guardianship]
`))
  assert.ok(documents.includes(`
  citizen-delivery:
    representation:
      register: civil-register
      mandateSources: [guardianship]
      representativeProfiles: [citizen]
`))
  assert.doesNotMatch(service + dev + documents + register, /clientCredentials|privateKeyRef|signingKeyRef|secret:|callContext:/u)
  assert.deepEqual((await readdir(join(project, 'functions'))).sort(), ['read-document'])
  assert.match(await read('web/public/index.html'), /<title>.+<\/title>/u)
  assert.ok(await read('web/src/page.ts'))
  const files = await readdir(project, { recursive: true })
  assert.deepEqual(files.filter(file => /(?:runtime|session).*\.yaml$/u.test(file)), [])
})

test('the guardian reads as caller and only the checker profile is added to BReg', async () => {
  const { yaml: { register, sourceRegister, service, dev, starterService, starterDev } } = await stagedPreview()
  const { checker, ...profiles } = register.accessProfiles
  assert.deepEqual({ ...register, accessProfiles: profiles }, sourceRegister)
  assert.deepEqual(checker.permissions, { mandateChecks: ['guardianship'] })
  assert.deepEqual(service.products, {
    breg: { projects: { 'civil-register': { path: 'registry' } } },
    documents: { path: 'documents' },
  })
  assert.deepEqual(service.functions, {
    'read-document': { asCaller: ['documents'], callers: { page: { roles: ['guardian'] } } },
  })
  assert.deepEqual(service.roles, {
    ...starterService.roles,
    registrar: { actorKind: 'human', accessProfiles: { breg: ['registrar'] } },
    guardian: { actorKind: 'human', accessProfiles: { breg: ['guardian'] } },
    checker: { actorKind: 'service', accessProfiles: { breg: ['checker'] } },
  })
  assert.equal(dev.issuer, 'run')
  assert.deepEqual(dev.audiences, { ...starterDev.audiences, 'civil-register': 'urn:test:register' })
  assert.deepEqual(dev.people, {
    ...starterDev.people,
    registrar: { subject: 'synthetic-registrar', client: 'registry-portal', roles: ['registrar'] },
    guardian: { subject: 'synthetic-guardian', client: 'citizen-portal', roles: ['guardian', 'citizen'] },
    checker: { subject: 'service', client: 'check-client', roles: ['checker'] },
  })
  assert.equal(dev.bindings, undefined)
  assert.deepEqual(dev.preview.actors, { guardian: { breg: { get: ['/v1/acting-for/parties'] } } })
})

async function stagedHandler(t, name) {
  const project = await stage(t)
  // Load the staged handler with the source client in place of the installed package and generated binding.
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier === '../../generated/server.js') {
        return { shortCircuit: true, url: 'data:text/javascript,export const defineFunction = (name, handler) => ({ name, handler })' }
      }
      if (specifier === '@registrystack/client/core') {
        return { shortCircuit: true, url: new URL('../../../clients/typescript/core.ts', import.meta.url).href }
      }
      return next(specifier, context)
    },
  })
  t.after(() => hooks.deregister())
  const { default: registered } = await import(join(project, 'functions', name, 'index.ts'))
  assert.equal(registered.name, name)
  return registered.handler
}

async function stagedRead(t) {
  const read = await stagedHandler(t, 'read-document')
  const request = new Request('https://preview.example/api/functions/read-document?documentId=' + documentId)
  return call => read(request, fakeContext('read-document', { asCaller: { documents: { call } } }))
}

test('the page reads one document as the caller and passes through only 404 resource.not-found', async t => {
  const invoke = await stagedRead(t)
  const call = t.mock.fn(async () => ({ data: { id: documentId, party, label: 'Synthetic document' } }))
  const success = await invoke(call)
  assert.equal(success.status, 200)
  assert.deepEqual(await success.json(), { id: documentId, party })
  assert.deepEqual(call.mock.calls.map(entry => entry.arguments), [['readDocument', { path: { documentId } }]])

  const refusal = (status, code) => new RegistryError({ kind: 'refused', reason: 'status', status, problem: { code } })
  const missing = await invoke(async () => { throw refusal(404, 'resource.not-found') })
  assert.equal(missing.status, 404)
  assert.deepEqual(await missing.json(), { code: 'resource.not-found' })
  for (const error of [
    refusal(404, 'other'), refusal(401, 'resource.not-found'), refusal(403, 'resource.not-found'),
    refusal(503, 'resource.not-found'), new Error('timeout'),
  ]) {
    await assert.rejects(invoke(async () => { throw error }), caught => caught === error)
  }
})

const party = '00000000-0000-4000-8000-000000000001'
const membership = '00000000-0000-4000-8000-000000000002'
const documentId = '00000000-0000-4000-8000-000000000003'
const register = 'urn:test:another-register'
const actingFor = { register, party }
const parties = [{ party: membership }, { party, recordType: 'person' }]
const missing = { code: 'resource.not-found' }
const runId = '0123456789abcdef0123456789abcdef'

async function journey(t, overrides = {}) {
  const project = await mkdtemp(join(tmpdir(), 'guardian-run-'))
  t.after(() => rm(project, { recursive: true }))
  const artifact = join(project, 'application-preview')
  await mkdir(artifact)
  await writeFile(join(artifact, 'manifest.json'), JSON.stringify(overrides.manifest ?? {}))
  const origin = port => 'http://127.0.0.1:' + port
  const report = {
    status: 'ready', run_id: runId, logs: join(project, 'logs'), application: origin(4100),
    signInAs: ['guardian'],
    products: { breg: origin(4101), documents: origin(4102) },
    ...overrides.report,
  }
  const events = []
  async function dev(action, ...args) {
    events.push([action, ...args])
    if (action === 'start') return report
    if (action === 'stop') return
    const alias = args[2]
    if (overrides.tokens?.[alias]) return overrides.tokens[alias]
    const product = alias === 'reader' ? 'documents' : 'breg'
    const header = join(project, alias)
    await writeFile(header, 'Authorization: Bearer ' + (alias === 'reader' ? readerToken : alias) + '\n', { mode: 0o600 })
    return { credentials: [{ product, header_file: header }] }
  }
  const page = {
    goto: async url => events.push(new URL(url).pathname),
    title: async () => 'Choose a test person',
    locator: selector => ({
      evaluateAll: async fn => fn([{ value: 'guardian' }]),
      allTextContents: async () => overrides.labels ?? ['guardian'],
      check: async () => events.push(selector),
    }),
    waitForURL: async predicate => assert.ok(predicate(new URL(report.application))),
    getByRole: () => ({ click: async () => events.push('sign in') }),
    context: () => ({ request: { get: async () => ({
      status: () => 200,
      json: async () => ({ signIn: 'preview', actingFor: null, claims: {
        rstack_dev_actor: 'guardian', sub: overrides.subject ?? 'synthetic-guardian', email: 'guardian@example.invalid',
      } }),
    }) } }),
    evaluate: (fn, input) => fn(input),
    close: async () => events.push('close'),
  }
  const browser = { newPage: async () => page }
  const requests = []
  const requestsByEvent = Object.create(null)
  let revoked = false
  const defaults = {
    personCreate: () => Response.json({ data: { recordId: party } }, { status: 201 }),
    guardianshipCreate: () => Response.json({ data: { recordId: membership } }, { status: 201, headers: { ETag: '"revision"' } }),
    documentReserve: () => Response.json({ document: { id: documentId, party } }, { status: 201 }),
    partiesList: () => Response.json({ register, parties, pageInfo: { hasMore: false, nextCursor: null } }),
    partyChoice: () => new Response(null, { status: 204 }),
    choiceConfirm: () => Response.json({ actingFor }),
    firstRead: () => Response.json({ id: documentId, party }),
    revoke: () => Response.json({ data: { recordId: membership } }, { headers: { ETag: '"revision-revoked"' } }),
    revokedRead: () => Response.json(missing, { status: 404 }),
    revokedChoice: () => Response.json({ actingFor }),
    clear: () => new Response(null, { status: 204 }),
  }
  const classify = (method, pathname) => {
    if (method === 'DELETE' && pathname === '/session/acting-for') return 'clear'
    if (method === 'POST' && pathname === '/v1/records/persons') return 'personCreate'
    if (method === 'POST' && pathname === '/v1/records/guardianships') return 'guardianshipCreate'
    if (method === 'PATCH' && pathname.startsWith('/v1/records/guardianships/')) {
      revoked = true
      return 'revoke'
    }
    if (method === 'POST' && pathname === '/v1/documents') return 'documentReserve'
    if (method === 'GET' && pathname === '/registry/civil-register/v1/acting-for/parties') return 'partiesList'
    if (method === 'PUT' && pathname === '/session/acting-for') return 'partyChoice'
    if (method === 'GET' && pathname === '/session/me') return revoked ? 'revokedChoice' : 'choiceConfirm'
    if (method === 'GET' && pathname === '/api/functions/read-document') return revoked ? 'revokedRead' : 'firstRead'
    throw new Error(`Unexpected fixture request ${method} ${pathname}`)
  }
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    const request = new Request(new URL(path, report.application), init)
    const url = new URL(request.url)
    events.push([request.method, url.port, url.pathname + url.search])
    const event = classify(request.method, url.pathname)
    requests.push(request)
    ;(requestsByEvent[event] ??= []).push(request)
    const answer = (event === 'clear' ? overrides.clear : overrides.on?.[event]) ?? defaults[event]
    if (answer instanceof Error) throw answer
    return typeof answer === 'function' ? answer() : answer
  })
  const start = async () => ({ code: 0, stdout: JSON.stringify(await dev('start', project, '--ttl', '5m')) })
  const run = () => browserGuardianProbe(browser, start, dev, async ms => events.push(ms))
  return { run, project, events, requests, requestsByEvent }
}

const failedStart = { status: 'ready', run_id: runId, scenarios: [{ result: 'passed' }, { result: 'failed' }] }

async function rejectedStart(t, stdout, code = 1) {
  const script = `
    const args = process.argv.slice(1)
    if (args.join(' ') !== 'dev start fixture --ttl 5m --format json') process.exit(2)
    process.stdout.write(process.env.REPORT)
    process.stderr.write('unexpected raw diagnostic')
    process.exitCode = ${code}
  `
  const start = () => startGuardian(process.execPath, ['-e', script], { REPORT: stdout }, 'fixture')
  const dev = t.mock.fn()
  await assert.rejects(browserGuardianProbe(null, start, dev), { message: 'Guardian preview failed during startup.' })
  return dev.mock.calls.map(call => call.arguments)
}

test('a failed startup scenario leaves a ready guardian run to clean before registration', async t => {
  assert.deepEqual(await rejectedStart(t, JSON.stringify(failedStart)), [['stop', runId, '--clean']])
})

test('a refused or unreadable guardian start gives no run to stop', async t => {
  for (const stdout of [
    JSON.stringify({ run_id: runId, error: { message: 'unexpected raw diagnostic' } }),
    JSON.stringify({ ...failedStart, status: 'stopping' }),
    JSON.stringify({ ...failedStart, run_id: '../another-run' }),
    JSON.stringify({ ...failedStart, scenarios: [] }),
    '{invalid', '',
  ]) {
    assert.deepEqual(await rejectedStart(t, stdout), [])
  }
  assert.deepEqual(await rejectedStart(t, JSON.stringify(failedStart), 2), [])
})

test('the guardian chooses the child, reads, loses access after revocation and clears the choice', async t => {
  const { run, project, events, requestsByEvent } = await journey(t)
  await run()
  const read = ['GET', '4100', '/api/functions/read-document?documentId=' + documentId]
  const guardianshipPatch = ['PATCH', '4101', '/v1/records/guardianships/' + membership + '?accessProfile=registrar']
  assert.deepEqual(events, [
    ['start', project, '--ttl', '5m'],
    ['token', runId, '--as', 'registrar'],
    ['POST', '4101', '/v1/records/persons?accessProfile=registrar'],
    ['POST', '4101', '/v1/records/guardianships?accessProfile=registrar'],
    ['token', runId, '--as', 'reader'],
    ['POST', '4102', '/v1/documents'],
    '/session/sign-in', 'input[name="identity"][value="guardian"]', 'sign in',
    ['GET', '4100', '/registry/civil-register/v1/acting-for/parties'],
    ['PUT', '4100', '/session/acting-for'], ['GET', '4100', '/session/me'], read,
    guardianshipPatch,
    60_000, read, ['GET', '4100', '/session/me'],
    ['DELETE', '4100', '/session/acting-for'],
    'close', ['stop', runId, '--clean'],
  ])
  const req = name => {
    assert.equal(requestsByEvent[name]?.length, 1, name)
    return requestsByEvent[name][0]
  }
  const person = req('personCreate')
  const grant = req('guardianshipCreate')
  const reserve = req('documentReserve')
  const list = req('partiesList')
  const choice = req('partyChoice')
  const confirmation = req('choiceConfirm')
  const firstRead = req('firstRead')
  const revoke = req('revoke')
  const refused = req('revokedRead')
  const me = req('revokedChoice')
  const clear = req('clear')
  assert.deepEqual((await person.json()).data, { fullName: 'Child One', birthDate: '2018-04-12' })
  const { data } = await grant.json()
  assert.equal(data.person, party)
  assert.equal(data.guardianPrincipal, 'synthetic-guardian')
  assert.equal(data.active, true)
  assert.ok(Date.parse(data.validFrom) <= Date.now() && Date.parse(data.validUntil) > Date.now())
  const body = await reserve.json()
  assert.equal(body.policyId, 'citizen-delivery')
  assert.equal(body.party, party)
  assert.deepEqual(body.custodian, { signInIssuer: 'https://identity.example.test', subject: 'starter-citizen' })
  assert.equal(body.mediaType, 'application/pdf')
  assert.ok(body.length > 0)
  assert.match(body.expectedDigest, /^sha256:[0-9a-f]{64}$/u)
  assert.deepEqual(await choice.json(), actingFor)
  assert.equal(revoke.headers.get('If-Match'), '"revision"')
  assert.equal(revoke.headers.get('Content-Type'), 'application/json-patch+json')
  assert.deepEqual(await revoke.json(), [{ op: 'replace', path: '/data/active', value: false }])
  const writerKeys = [person, grant, reserve, revoke].map(request => request.headers.get('Idempotency-Key'))
  assert.equal(new Set(writerKeys).size, 4)
  for (const request of [person, grant, reserve, revoke]) {
    assert.ok(request.headers.get('Authorization') === (request === reserve ? `Bearer ${readerToken}` : 'Bearer registrar'))
    assert.ok(request.headers.has('Idempotency-Key'))
  }
  for (const request of [list, choice, confirmation, firstRead, refused, me, clear]) {
    assert.equal(request.headers.get('Registry-Client'), 'page')
    assert.ok(!request.headers.has('Authorization'))
  }
})

test('a guardianship without an ETag stops the run before reservation or sign-in', async t => {
  const grant = Response.json({ data: { recordId: membership } }, { status: 201 })
  const { run, events, requests } = await journey(t, { on: { guardianshipCreate: grant } })
  await assert.rejects(run, { message: 'Guardian preview failed during guardianship registration.' })
  assert.equal(requests.length, 2)
  assert.deepEqual(events.at(-1), ['stop', runId, '--clean'])
})

for (const [name, document] of [
  ['another party', { id: documentId, party: membership }],
  ['no party', { id: documentId }],
  ['no document ID', { party }],
]) {
  test('a reservation with ' + name + ' stops the run before sign-in', async t => {
    const reservation = Response.json({ document }, { status: 201 })
    const { run, events } = await journey(t, { on: { documentReserve: reservation } })
    await assert.rejects(run, { message: 'Guardian preview failed during document reservation.' })
    assert.deepEqual(events.slice(-2), [['POST', '4102', '/v1/documents'], ['stop', runId, '--clean']])
  })
}

for (const [name, data] of [
  ['another party', { id: documentId, party: membership }],
  ['no party', { id: documentId }],
]) {
  test('a represented read with ' + name + ' fails and clears the choice', async t => {
    const invoke = await stagedRead(t)
    const response = await invoke(async () => ({ data }))
    const { run, events } = await journey(t, { on: { firstRead: response } })
    await assert.rejects(run, { message: 'Guardian preview failed during represented read.' })
    assert.deepEqual(events.at(-3), ['DELETE', '4100', '/session/acting-for'])
  })
}

const badActingFor = [
  ['lost choice', null],
  ['changed register', { register: 'urn:test:other', party }],
  ['changed party', { register, party: membership }],
]

for (const [name, step, overrides] of [
  ['wrong guardian', 'guardian sign-in', { subject: 'unexpected' }],
  ['extra picker label', 'guardian sign-in', { labels: ['guardian', 'checker'] }],
  ...[
    ['list without 200', Response.json({ register, parties }, { status: 403 })],
    ['unlisted child', Response.json({ register, parties: [{ party: membership }] })],
    ['empty list', Response.json({ register, parties: [] })],
    ['missing register', Response.json({ parties })],
    ['empty register', Response.json({ register: '', parties })],
  ].map(([label, reply]) => [label, 'parties list', { on: { partiesList: reply } }]),
  ['choice without 204', 'party choice', { on: { partyChoice: new Response() } }],
  ['refused register', 'party choice', { on: { partyChoice: new Response(null, { status: 400 }) } }],
  ...[
    ['confirmation without 200', Response.json({ actingFor }, { status: 403 })],
    ['missing choice', Response.json({ actingFor: null })],
    ['wrong register', Response.json({ actingFor: { register: 'urn:test:other', party } })],
    ['wrong child', Response.json({ actingFor: { register, party: membership } })],
  ].map(([label, reply]) => [label, 'choice confirmation', { on: { choiceConfirm: reply } }]),
  ['another document', 'represented read', { on: { firstRead: Response.json({ id: party, party }) } }],
  ['read without 200', 'represented read', { on: { firstRead: Response.json({ id: documentId, party }, { status: 201 }) } }],
  ['failed revocation', 'revocation', { on: { revoke: new Response(null, { status: 412 }) } }],
  ['revocation without ETag', 'revocation', { on: { revoke: Response.json({ data: { recordId: membership } }) } }],
  ['revocation unchanged ETag', 'revocation', {
    on: { revoke: Response.json({ data: { recordId: membership } }, { headers: { ETag: '"revision"' } }) },
  }],
  ...[200, 401, 403, 503].map(status =>
    ['revoked read ' + status, 'revoked read', { on: { revokedRead: Response.json(missing, { status }) } }]),
  ['another 404', 'revoked read', { on: { revokedRead: Response.json({ code: 'other' }, { status: 404 }) } }],
  ['timeout', 'revoked read', { on: { revokedRead: new Error('unexpected raw timeout') } }],
  ...badActingFor.map(([label, value]) => [label, 'revoked read', { on: { revokedChoice: Response.json({ actingFor: value }) } }]),
  ['clear without 204', 'clearing the choice', { clear: new Response() }],
]) {
  test('the guardian probe fails safely and cleans up on ' + name, async t => {
    const { run, events } = await journey(t, overrides)
    await assert.rejects(run, error => {
      assert.equal(error.message, 'Guardian preview failed during ' + step + '.')
      assert.doesNotMatch(error.message, /unexpected raw timeout/u)
      return true
    })
    if (step === 'parties list') {
      assert.deepEqual(events.at(-3), ['GET', '4100', '/registry/civil-register/v1/acting-for/parties'])
    } else if (step === 'party choice') {
      assert.deepEqual(events.at(-3), ['PUT', '4100', '/session/acting-for'])
    } else if (['choice confirmation', 'represented read', 'revocation', 'revoked read'].includes(step)) {
      assert.deepEqual(events.at(-3), ['DELETE', '4100', '/session/acting-for'])
      if (step === 'choice confirmation') assert.deepEqual(events.at(-4), ['GET', '4100', '/session/me'])
    }
    assert.deepEqual(events.slice(-2), ['close', ['stop', runId, '--clean']])
  })
}

for (const source of ['report', 'manifest']) {
  test('the guardian probe rejects binding keys and paths in the ' + source, async t => {
    for (const leak of [
      { key_file: 'private' }, { privateKeyRef: 'private' }, { signingKeyRef: 'private' },
      { file: 'private/documents-mandate-civil-register-key' }, { file: 'private/session-call-context-key' },
      { file: 'private/session-call-context-jwks' }, { jwk: { kty: 'EC', d: 'private' } },
      { ref: 'secret:file/checker' },
    ]) {
      const { run, events } = await journey(t, { [source]: { nested: leak } })
      await assert.rejects(run, { message: 'Guardian preview failed during disclosure check.' })
      assert.deepEqual(events.slice(1), [['stop', runId, '--clean']])
    }
  })
}
