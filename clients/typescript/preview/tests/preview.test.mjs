import { strict as assert } from 'node:assert'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { chmod, cp, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, stat, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer, request } from 'node:http'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { functionHostAuthorizer, maxRequestBodySize, startFunctionHost } from '../host.mjs'
import { actorGatewayOptions, collectStaticFiles, compileRoutes, previewPolicy, startPreviewGateway } from '../gateway.mjs'
import {
  configEnvironment, configure, functionPerson, functionProducts, healthPath, machineFunctions, manifestFunctionLimits,
  prepareRuntimeConfig, readHostKey,
} from '../config.mjs'
import { buildPreview, generationError, generatorArguments, previewManifest } from '../build.mjs'
import { createHash } from 'node:crypto'

// The person a gateway names for a page function call, and the caller kind of a call's caller header.
const pagePerson = { subject: 'holder-subject', issuer: 'https://issuer.example', signInKind: 'holder' }
const callerVia = value => value == null ? value : JSON.parse(Buffer.from(value, 'base64url').toString('utf8')).via
// A function as the plan lists it for the bundle manifest, with the default limits.
const manifestItem = id => ({
  id, entry: 'functions/' + id + '.mjs', secrets: [], timeoutSeconds: 10, bodyBytes: 1048576, concurrency: { perCaller: 8, total: 32 },
})

test('preview policy matches both Record revision parameters without expanding methods or routes', () => {
  const recordId = '00000000-0000-0000-0000-000000000001'
  const root = '/v1/records/applications/'
  for (const id of ['{record_id}', '{recordId}']) {
    const policy = previewPolicy({ page: '/', functions: [], breg: { get: [root + id + '/revisions/{revision}'] } })
    assert.equal(policy.allowsBreg('GET', root + recordId + '/revisions/2'), true)
    assert.equal(policy.allowsBreg('GET', root + recordId + '/revisions/9223372036854775807'), true)
    assert.equal(policy.allowsBreg('POST', root + recordId + '/revisions/2'), false)
    for (const suffix of ['0', '-1', '2%2fother', '9223372036854775808', '2/another']) {
      assert.equal(policy.allowsBreg('GET', root + recordId + '/revisions/' + suffix), false)
    }
    assert.equal(policy.allowsBreg('GET', root + 'not-a-uuid/revisions/2'), false)
  }
  for (const path of [root + '{anything}', root + '{recordId}/{record_id}', root + '{recordId}/revisions/{revision}/{revision}']) {
    assert.throws(() => previewPolicy({ page: '/', functions: [], breg: { get: [path] } }), /preview route/u)
  }
})

test('the preview manifest leaves out the BReg project path', () => {
  const product = { id: 'businesses', member: 'businesses', project: '/home/builder/service/project', audience: 'urn:example:businesses', profile: 'registrar' }
  const register = { ...manifestItem('register'), secrets: ['registry-key'], bodyBytes: 2048 }
  const plan = {
    declarationDigest: 'a'.repeat(64), serviceId: 'register-business', product, preview: { page: '/', functions: ['register'] },
    functionProducts: { register: ['businesses'] }, machineFunctions: [], manifestFunctions: [register],
  }
  const manifest = JSON.parse(previewManifest(plan, ['register'], 'project/web/dist'))
  assert.deepEqual(manifest.product, { id: 'businesses', member: 'businesses', audience: 'urn:example:businesses', profile: 'registrar' })
  assert.ok(!JSON.stringify(manifest).includes('/home/builder'))
  // Each function is the item the plan lists for it, and the manifest names the service.
  assert.deepEqual(manifest.functions, [register])
  assert.equal(manifest.serviceId, 'register-business')
  for (const manifestFunctions of [[], [manifestItem('other')], [register, manifestItem('other')], undefined]) {
    assert.throws(() => previewManifest({ ...plan, manifestFunctions }, ['register'], 'project/web/dist'),
      /The plan lists other manifest functions than the preview builds\./u)
  }
  assert.deepEqual(manifest.functionProducts, { register: ['businesses'] })
  assert.deepEqual(manifest.machineFunctions, [])
  assert.equal(manifest.staticOutput, 'project/web/dist')
  assert.equal(manifest.declarationDigest, plan.declarationDigest)
  assert.deepEqual(manifest.routeProducts, [])
  assert.equal(plan.product.project, '/home/builder/service/project', 'the checked plan keeps its path')
})

test('preview build forwards the generator diagnostic', async (t) => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-preview-diagnostic-')))
  t.after(() => rm(root, { recursive: true }))
  const file = join(root, 'service.yaml')
  const ui = join(root, 'web')
  const entry = join(root, 'functions', 'renew', 'index.ts')
  const generator = join(root, 'generator')
  await mkdir(ui)
  await mkdir(join(root, 'functions', 'renew'), { recursive: true })
  await writeFile(file, 'fixture declaration')
  await writeFile(entry, 'export default () => {}')
  const diagnostic = '/paths/~1v1~1records~1fixture/get: unsupported fixture schema'
  await writeFile(generator, `#!/bin/sh\nprintf '%s\\n' '${diagnostic}' >&2\nexit 1\n`, { mode: 0o700 })
  const execPath = process.execPath
  process.execPath = generator
  try {
    await assert.rejects(buildPreview({
      file, workspaceRoot: root, declarationDigest: createHash('sha256').update('fixture declaration').digest('hex'),
      product: { id: 'licenses', member: 'licenses', project: root, profile: 'holder' },
      ui: { project: ui, output: join(ui, 'dist') },
      functions: { renew: entry },
      preview: { page: '/', breg: {}, functions: ['renew'] },
      functionProducts: { renew: ['licenses'] },
      manifestFunctions: [manifestItem('renew')],
    }, join(root, 'artifact')), { message: diagnostic })
  } finally {
    process.execPath = execPath
  }
})

test('build stages a page-only preview without any function sources or bundles', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-preview-page-only-')))
  t.after(() => rm(root, { recursive: true }))
  const file = join(root, 'service.yaml')
  const ui = join(root, 'web')
  const artifact = join(root, 'artifact')
  await mkdir(join(ui, 'src'), { recursive: true })
  await mkdir(join(ui, 'public'))
  await writeFile(file, 'fixture declaration')
  await writeFile(join(ui, 'src', 'page.ts'), 'document.title = "Page only"')
  await writeFile(join(ui, 'public', 'index.html'), '<script src="/app.js"></script>')

  for (const prefix of ['api', 'registry', '_rstack', 'apiary', 'assets/api']) {
    await mkdir(join(ui, 'public', prefix), { recursive: true })
    await writeFile(join(ui, 'public', prefix, 'theme.css'), 'body { color: green }')
  }

  // This page uses no generated bindings. The installed browser journey
  // separately proves that the real generator and native tools work together.
  const generator = join(root, 'generator')
  await writeFile(generator, '#!/usr/bin/env bash\nset -euo pipefail\n', { mode: 0o700 })
  const execPath = process.execPath
  process.execPath = generator
  try {
    await buildPreview({
      file, workspaceRoot: root, declarationDigest: createHash('sha256').update('fixture declaration').digest('hex'),
      product: { id: 'licenses', member: 'licenses', project: root, profile: 'holder' },
      ui: { project: ui, output: join(ui, 'dist') },
      functions: {},
      preview: { page: '/', breg: {}, functions: [] },
    }, artifact)
  } finally {
    process.execPath = execPath
  }
  const manifest = JSON.parse(await readFile(join(artifact, 'manifest.json'), 'utf8'))
  assert.deepEqual(manifest.functions, [])
  assert.match(await readFile(join(artifact, manifest.staticOutput, 'app.js'), 'utf8'), /Page only/u)
  for (const prefix of ['api', 'registry', '_rstack']) {
    await assert.rejects(stat(join(artifact, manifest.staticOutput, prefix, 'theme.css')), { code: 'ENOENT' })
  }
  for (const prefix of ['apiary', 'assets/api']) {
    assert.match(await readFile(join(artifact, manifest.staticOutput, prefix, 'theme.css'), 'utf8'), /green/u)
  }
  await assert.rejects(stat(join(artifact, 'project', 'functions')), { code: 'ENOENT' })
  await assert.rejects(stat(join(artifact, 'functions')), { code: 'ENOENT' })

  const reservation = createServer()
  await new Promise(resolve => reservation.listen(0, '127.0.0.1', resolve))
  const port = reservation.address().port
  const origin = 'http://127.0.0.1:' + port
  const authorizationFile = join(root, 'authorization')
  const runFile = join(root, 'application-run.json')
  const configFile = join(root, 'config.json')
  await writeFile(authorizationFile, 'Authorization: Bearer synthetic.actor.token\n', { mode: 0o600 })
  await writeFile(runFile, JSON.stringify({
    schema: 'registry-stack.local-service-preview/v1', runId: 'fixture-run', origin, port, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: manifest.product.audience },
    preview: { productId: 'licenses', profile: 'holder', declarationDigest: manifest.declarationDigest, authorizationFile },
  }))
  const prepared = await configure({ artifact: manifest, deployment: file, runFile })
  await writeFile(configFile, JSON.stringify(prepared))
  await new Promise(resolve => reservation.close(resolve))
  const runner = spawn(process.execPath, [join(artifact, 'run.mjs')], {
    env: { ...process.env, PATH: root, [configEnvironment]: configFile, RSTACK_PREVIEW_REQUIRE_SANDBOX: '1' },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  runner.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk })
  const finished = once(runner, 'close')
  try {
    let response
    for (let attempt = 0; attempt < 200 && runner.exitCode === null; attempt++) {
      response = await fetch(origin, { signal: AbortSignal.timeout(250) }).catch(() => undefined)
      if (response?.ok) break
      await delay(25)
    }
    assert.ok(response?.ok, stderr)
    assert.match(await response.text(), /app\.js/u)
    await assert.rejects(stat(join(root, 'function-sandbox.json')), { code: 'ENOENT' })
  } finally {
    runner.kill()
    await finished
  }
})

test('prepare requires a host for Coordinator-only functions and omits it for function-free previews', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-page-only-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  await writeFile(deployment, 'fixture declaration')
  const declarationDigest = createHash('sha256').update('fixture declaration').digest('hex')
  const artifact = {
    declarationDigest,
    product: { id: 'licenses', member: 'licenses', audience: 'urn:preview', profile: 'holder' },
    preview: { page: '/', breg: {}, functions: [] },
  }
  const run = {
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin: 'http://127.0.0.1:23456', port: 23456, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:preview' },
    preview: {
      productId: 'licenses', profile: 'holder', declarationDigest, authorizationFile: join(root, 'authorization'),
    },
  }
  const config = await prepareRuntimeConfig({ artifact, deployment, run })
  assert.equal(Object.hasOwn(config.preview, 'functionHost'), false)
  const withHost = { ...run, preview: {
    ...run.preview, functionHost: { port: 45678, keyFile: join(root, 'key') },
  } }
  await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run: withHost }), /without functions/u)

  const coordinatorOnly = { ...artifact, preview: { ...artifact.preview, coordinatorFunctions: ['publish'] } }
  await assert.rejects(prepareRuntimeConfig({ artifact: coordinatorOnly, deployment, run }), /reserved function host/u)
  const coordinatorConfig = await prepareRuntimeConfig({ artifact: coordinatorOnly, deployment, run: withHost })
  assert.deepEqual(coordinatorConfig.preview.functionHost, withHost.preview.functionHost)
})

test('prepare binds the run to the declaration, product, audience and loopback address', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-test-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  const authorizationFile = join(root, 'authorization')
  await writeFile(deployment, 'service declaration')
  await writeFile(authorizationFile, 'Authorization: Bearer synthetic.actor.token\n', { mode: 0o600 })
  const keyFile = join(root, 'function-host-key')
  const declarationDigest = createHash('sha256').update('service declaration').digest('hex')
  const artifact = {
    declarationDigest,
    product: { id: 'licenses', member: 'licenses', audience: 'urn:preview', profile: 'holder' },
    preview: { page: '/', functions: ['renew'], breg: {} },
  }
  const run = {
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin: 'http://127.0.0.1:23456', port: 23456, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:preview' },
    preview: {
      productId: 'licenses', profile: 'holder', authorizationFile, declarationDigest,
      functionHost: { port: 45678, keyFile },
    },
  }
  const valid = await prepareRuntimeConfig({ artifact, deployment, run })
  assert.equal(valid.breg.baseUrl, run.breg.baseUrl)
  assert.deepEqual(valid.preview.functionHost, { port: 45678, keyFile })
  for (const invalid of [
    { ...run, breg: { ...run.breg, audience: 'urn:wrong' } },
    { ...run, breg: { ...run.breg, baseUrl: 'http://example.test:34567' } },
    { ...run, preview: { ...run.preview, productId: 'wrong' } },
    { ...run, preview: { ...run.preview, profile: 'wrong' } },
    { ...run, preview: { ...run.preview, declarationDigest: 'wrong' } },
    { ...run, port: 34567 },
    { ...run, preview: { ...run.preview, functionHost: undefined } },
    { ...run, preview: { ...run.preview, functionHost: { port: 23456, keyFile } } },
    { ...run, preview: { ...run.preview, functionHost: { port: 34567, keyFile } } },
    { ...run, preview: { ...run.preview, functionHost: { port: 0, keyFile } } },
    { ...run, preview: { ...run.preview, functionHost: { port: 45678, keyFile: 'relative-key' } } },
  ]) {
    await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run: invalid }))
  }
  await writeFile(deployment, 'changed declaration')
  await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run }), /declaration changed/i)
})

test('prepare accepts one checked Session gateway and exact authored actor profiles', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-session-config-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  await writeFile(deployment, 'session preview declaration')
  const declarationDigest = createHash('sha256').update('session preview declaration').digest('hex')
  const artifact = {
    declarationDigest,
    product: { id: 'permits', member: 'permits', audience: 'urn:permits', profile: 'permit-reader' },
    routeProducts: [{ id: 'casework', kind: 'casework', audience: 'urn:casework' }],
    preview: { page: '/', functions: [], actors: {
      applicant: { breg: {}, casework: {} }, officer: { breg: {}, casework: {} },
    } },
  }
  const session = {
    publicOrigin: 'http://127.0.0.1:45671',
    checkOrigin: 'http://127.0.0.1:45672',
    actorProfiles: { applicant: null, officer: 'permit-officer' },
    products: {
      permits: {
        origin: 'http://127.0.0.1:45673',
        actorProfiles: { applicant: null, officer: 'permit-officer' },
      },
      casework: {
        origin: 'http://127.0.0.1:45676',
        actorProfiles: { applicant: null, officer: 'permit-officer' },
      },
    },
  }
  const run = {
    schema: 'registry-stack.local-service-preview/v1', runId: '00000000000040008000000000000123',
    origin: 'http://127.0.0.1:45670', port: 45670, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:45673', audience: 'urn:permits' },
    preview: { productId: 'permits', profile: 'permit-reader', declarationDigest, session },
  }
  const prepared = await prepareRuntimeConfig({ artifact, deployment, run })
  assert.deepEqual(prepared.preview.session, session)
  const https = { browserOrigin: 'https://preview.example.test:8443', issuerUpstream: 'http://127.0.0.1:45680' }
  const prepareHttps = changes => prepareRuntimeConfig({ artifact, deployment, run: {
    ...run, preview: { ...run.preview, session: { ...session, ...https, ...changes } },
  } })
  const proxied = await prepareHttps()
  assert.equal(proxied.origin, run.origin)
  assert.deepEqual(proxied.preview.session, { ...session, ...https })
  for (const changes of [
    { browserOrigin: 'http://preview.example.test' },
    { browserOrigin: 'https://preview.example.test/' },
    { browserOrigin: undefined },
    { issuerUpstream: undefined },
    { issuerUpstream: 'http://preview.example.test:45680' },
    { issuerUpstream: run.origin },
    { issuerUpstream: session.checkOrigin },
    { issuerUpstream: session.products.casework.origin },
  ]) {
    await assert.rejects(prepareHttps(changes), /HTTPS preview|Session preview/u)
  }
  const reviewSession = {
    ...session,
    reviewCheckOrigin: 'http://127.0.0.1:45677',
    reviewRelay: { port: 45678 },
  }
  const preparedReview = await prepareRuntimeConfig({ artifact, deployment, run: {
    ...run, preview: { ...run.preview, session: reviewSession },
  } })
  assert.deepEqual(preparedReview.preview.session.reviewRelay, { port: 45678 })
  for (const changed of [
    { ...reviewSession, reviewRelay: undefined },
    { ...session, reviewRelay: { port: 45678 } },
    { ...reviewSession, reviewRelay: { port: 45670 } },
    { ...reviewSession, reviewCheckOrigin: session.checkOrigin },
  ]) {
    await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run: {
      ...run, preview: { ...run.preview, session: changed },
    } }), /Session/u)
  }
  for (const changed of [
    { ...session, actorProfiles: { applicant: 'permit-applicant' } },
    { ...session, actorProfiles: { ...session.actorProfiles, invented: 'permit-reader' } },
    { ...session, actorProfiles: { ...session.actorProfiles, applicant: 'not a profile' } },
    { ...session, publicOrigin: run.origin },
    { ...session, checkOrigin: session.publicOrigin },
    { ...session, passCheckOrigin: 'http://example.test:45674' },
  ]) {
    await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run: {
      ...run, preview: { ...run.preview, session: changed },
    } }), /Session/u)
  }

  const withFunction = { ...artifact, preview: { ...artifact.preview, functions: ['draft'] } }
  const functionHost = { port: 45675, keyFile: join(root, 'function-key') }
  await assert.rejects(prepareRuntimeConfig({ artifact: withFunction, deployment, run: {
    ...run, preview: { ...run.preview, functionHost },
  } }), /pass check listener/u)
  const preparedFunction = await prepareRuntimeConfig({ artifact: withFunction, deployment, run: {
    ...run, preview: { ...run.preview, functionHost, session: { ...session, passCheckOrigin: 'http://127.0.0.1:45674' } },
  } })
  assert.equal(preparedFunction.preview.session.passCheckOrigin, 'http://127.0.0.1:45674')

  const preparedReviewFunction = await prepareRuntimeConfig({ artifact: withFunction, deployment, run: {
    ...run, preview: { ...run.preview, functionHost, session: {
      ...reviewSession,
      passCheckOrigin: 'http://127.0.0.1:45674',
      functionDoor: { port: 45679 },
    } },
  } })
  assert.deepEqual(preparedReviewFunction.preview.session.functionDoor, { port: 45679 })

  const serviceArtifact = {
    ...withFunction, serviceId: 'permits',
    routeProducts: [...artifact.routeProducts, { id: 'evidence-runtime', functionReference: 'evidence', kind: 'evidence' }],
    functionServiceProducts: { draft: { role: 'writer', products: ['permits', 'evidence'] } },
  }
  const client = 'permits-functions-writer'
  const serviceProducts = {
    permits: { runtimeId: 'permits', origin: run.breg.baseUrl, clientProfiles: { [client]: 'permit-writer' } },
    evidence: { runtimeId: 'evidence-runtime', origin: 'http://127.0.0.1:45677', clientProfiles: { [client]: null } },
  }
  const serviceRun = {
    ...run, preview: { ...preparedFunction.preview, session: { ...preparedFunction.preview.session, serviceProducts } },
  }
  const runFile = join(root, 'application-run.json')
  const authorizationFile = join(root, 'service-authorization')
  await writeFile(functionHost.keyFile, 'fixture', { mode: 0o600 })
  await writeFile(authorizationFile, 'Authorization: Bearer synthetic\n', { mode: 0o600 })
  const serviceCredential = { origin: run.breg.baseUrl, profile: 'permit-writer', authorizationFile }
  const evidenceCredential = { origin: serviceProducts.evidence.origin, profile: null, authorizationFile }
  const configureRun = async (manifest, input) => {
    await writeFile(runFile, JSON.stringify(input))
    return configure({ artifact: manifest, deployment, runFile })
  }
  assert.deepEqual((await configureRun(serviceArtifact, serviceRun)).preview.session.serviceProducts, serviceProducts)
  for (const invalid of [
    { permits: serviceProducts.permits },
    { ...serviceProducts, 'evidence-runtime': serviceProducts.evidence },
    { ...serviceProducts, evidence: { ...serviceProducts.evidence, runtimeId: 'casework' } },
    { ...serviceProducts, evidence: { ...serviceProducts.evidence, clientProfiles: { other: null } } },
    { ...serviceProducts, evidence: { ...serviceProducts.evidence, clientProfiles: { [client]: 'writer' } } },
    { ...serviceProducts, permits: { ...serviceProducts.permits, origin: 'http://127.0.0.1:45678' } },
    { ...serviceProducts, evidence: { ...serviceProducts.evidence, origin: session.checkOrigin } },
  ]) {
    await assert.rejects(prepareRuntimeConfig({ artifact: serviceArtifact, deployment, run: {
      ...serviceRun, preview: { ...serviceRun.preview, session: { ...serviceRun.preview.session, serviceProducts: invalid } },
    } }), /Session.*service product/u)
  }
  const mixed = { ...serviceArtifact, machineFunctions: ['draft'] }
  await assert.rejects(configureRun(mixed, serviceRun), /credential for each declared service role and product/u)
  const bindings = { writer: { permits: serviceCredential, evidence: evidenceCredential } }
  const withCredentials = { ...serviceRun, preview: { ...serviceRun.preview, functionServiceCredentials: bindings } }
  await configureRun(mixed, withCredentials)
  await assert.rejects(configureRun(mixed, {
    ...withCredentials, preview: { ...withCredentials.preview, session: preparedFunction.preview.session },
  }), /Session.*service product/u)
  const legacyArtifact = { ...serviceArtifact, preview: { ...serviceArtifact.preview, actor: 'applicant', actors: undefined } }
  const legacy = { ...withCredentials, preview: { ...withCredentials.preview, session: undefined, authorizationFile } }
  await configureRun(legacyArtifact, legacy)
  await assert.rejects(configureRun(legacyArtifact, {
    ...legacy, preview: { ...legacy.preview, functionServiceCredentials: undefined },
  }), /credential for each declared service role and product/u)
})

test('prepare accepts exactly the clean Registry Session path-prefix grammar', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-session-prefix-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  await writeFile(deployment, 'session prefix declaration')
  const declarationDigest = createHash('sha256').update('session prefix declaration').digest('hex')
  const artifact = {
    declarationDigest,
    product: { id: 'permits', member: 'permits', audience: 'urn:permits', profile: 'permit-reader' },
    routeProducts: [{ id: 'casework', kind: 'casework', audience: 'urn:casework' }],
    preview: { page: '/', functions: [], actors: { applicant: { breg: {}, casework: {} } } },
  }
  const session = {
    publicOrigin: 'http://127.0.0.1:45671',
    checkOrigin: 'http://127.0.0.1:45672',
    actorProfiles: { applicant: 'permit-applicant' },
    products: {
      permits: { origin: 'http://127.0.0.1:45673', actorProfiles: { applicant: 'permit-applicant' } },
      casework: { origin: 'http://127.0.0.1:45674', actorProfiles: { applicant: 'caseworker' } },
    },
    moduleRoutes: [{ product: 'permits', prefix: '/_staff/', rewrite: '/', signIns: ['staff'] }],
    pages: [
      { prefix: '/', match: 'exact', signIn: 'applicant', public: false },
      { prefix: '/.portal/', match: 'prefix', signIn: 'staff', public: false },
      { prefix: '/' + 'a'.repeat(255), match: 'prefix', signIn: null, public: true },
    ],
    callerActors: [['staff', 'https://issuer.example', 'subject', 'applicant']],
  }
  const run = {
    schema: 'registry-stack.local-service-preview/v1', runId: '00000000000040008000000000000123',
    origin: 'http://127.0.0.1:45670', port: 45670, insecureLocal: true,
    breg: { baseUrl: session.products.permits.origin, audience: 'urn:permits' },
    preview: { productId: 'permits', profile: 'permit-reader', declarationDigest, session },
  }

  const prepared = await prepareRuntimeConfig({ artifact, deployment, run })
  assert.deepEqual(prepared.preview.session.moduleRoutes, session.moduleRoutes)
  assert.deepEqual(prepared.preview.session.pages, session.pages)

  for (const prefix of [
    '', 'staff/', '/staff//records', '/staff/./records', '/staff/../records',
    '/staff%2Frecords', '/staff\\records', '/staff?records', '/staff#records',
    '/staff records', '/staff/\n', '/staff/\r', '/staff/\t', '/staff/\u007f', '/staff/\u0080', '/' + 'a'.repeat(256),
  ]) {
    await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run: {
      ...run,
      preview: {
        ...run.preview,
        session: { ...session, pages: [{ prefix, match: 'prefix', signIn: 'staff', public: false }] },
      },
    } }), /Session preview needs distinct checked listeners/u)
  }
  for (const badPage of [
    { prefix: '/review/', match: 'exact', signIn: 'staff', public: false },
    { prefix: '/', match: 'other', signIn: 'staff', public: false },
    { prefix: '/public/', match: 'prefix', signIn: 'staff', public: true },
    { prefix: '/review/', match: 'prefix', signIn: null, public: false },
    { prefix: '/review/', match: 'prefix', signIn: 'BAD!', public: false },
    { prefix: '/review/', match: 'prefix', signIn: 'staff', public: 'no' },
    { prefix: '/review/', match: 'prefix', signIn: 'staff', public: false, extra: 1 },
  ]) {
    await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run: {
      ...run,
      preview: { ...run.preview, session: { ...session, pages: [badPage] } },
    } }), /Session preview needs distinct checked listeners/u)
  }
})

test('the preview gateway serves fonts and refuses unknown built assets', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-fonts-'))
  t.after(() => rm(root, { recursive: true }))
  const assets = [
    ['main.woff', 'font/woff'], ['main.woff2', 'font/woff2'],
    ['main.ttf', 'font/ttf'], ['main.otf', 'font/otf'],
  ]
  for (const name of ['index.html', 'ignored.wasm', 'ignored.txt', ...assets.map(([name]) => name)]) {
    await writeFile(join(root, name), name)
  }
  const gateway = await startPreviewGateway({
    port: 0, productId: 'registry', profile: null, breg: 'http://127.0.0.1:8000',
    publicDirectory: root, preview: { page: '/', functions: [], breg: {} },
  })
  t.after(gateway.close)
  for (const [name, type] of assets) {
    const response = await fetch(gateway.origin + '/' + name, { headers: { 'Registry-Client': 'page' } })
    assert.equal(response.status, 200, name)
    assert.equal(response.headers.get('content-type'), type, name)
    assert.equal(await response.text(), name)
  }
  for (const name of ['ignored.wasm', 'ignored.txt']) {
    assert.equal((await fetch(gateway.origin + '/' + name, { headers: { 'Registry-Client': 'page' } })).status, 404, name)
  }
})

test('a Session preview refuses its private source namespace without asking Session', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-private-source-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  await writeFile(join(root, 'main.css'), 'body {}')
  await writeFile(join(root, 'source-guide.css'), 'body {}')
  await mkdir(join(root, 'source'))
  await writeFile(join(root, 'source', 'guide.html'), '<p>Source guide</p>')
  await writeFile(join(root, 'source', 'guide.css'), 'body { color: green }')
  await mkdir(join(root, 'source', 'v1'))
  await writeFile(join(root, 'source', 'v1', 'docs.html'), '<p>Source API guide</p>')
  let checks = 0
  const session = {
    check: async request => {
      checks++
      if (['/source/guide.html', '/source/v1/docs.html'].includes(request.target)) {
        return { kind: 'allow', headers: new Headers() }
      }
      return { kind: 'answer', response: new Response(null, { status: 401 }) }
    },
  }
  const options = {
    port: 0,
    session,
    sessionProducts: { registry: { origin: 'http://127.0.0.1:8000', kind: 'breg' } },
    publicDirectory: root,
    preview: { page: '/', functions: [], actors: { reader: {} } },
  }
  const publicGateway = await startPreviewGateway(options)
  t.after(publicGateway.close)
  const docs = await fetch(publicGateway.origin + '/source/v1/docs.html')
  assert.equal(docs.status, 200)
  assert.equal(await docs.text(), '<p>Source API guide</p>')

  const gateway = await startPreviewGateway({ ...options, privateSourceRelay: true })
  t.after(gateway.close)

  assert.equal((await fetch(gateway.origin + '/main.css')).status, 200)
  assert.equal((await fetch(gateway.origin + '/source-guide.css')).status, 200)
  assert.equal((await fetch(gateway.origin + '/source/guide.css')).status, 200)
  const guide = await fetch(gateway.origin + '/source/guide.html')
  assert.equal(guide.status, 200)
  assert.equal(await guide.text(), '<p>Source guide</p>')
  assert.equal((await fetch(gateway.origin + '/source/v1/registry')).status, 404)
  assert.equal((await fetch(gateway.origin + '/source/v1/docs.html')).status, 404)
  assert.equal(checks, 2)
  assert.equal((await fetch(gateway.origin + '/')).status, 401)
  assert.equal(checks, 3)
})

test('built pages expose only the accepted generation through the protected reload route', async t => {
  const page = text => new Map([['/index.html', { type: 'text/html; charset=utf-8', data: Buffer.from(text) }]])
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-reload-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>First</p>')
  let active = { id: 1, staticFiles: page('<p>First</p>') }
  const gateway = await startPreviewGateway({
    port: 0, productId: 'registry', profile: null, breg: 'http://127.0.0.1:8000',
    preview: { page: '/', functions: [], breg: {} },
    publicDirectory: root, generations: { current: () => active }, reloadPage: true,
  })
  t.after(gateway.close)
  const request = (path, options) => fetch(gateway.origin + path, options)
  const marker = { 'Registry-Client': 'page', Origin: gateway.origin, 'Sec-Fetch-Site': 'same-origin' }
  const events = '/_rstack/events'
  assert.equal((await request(events)).status, 403)
  for (const headers of [{ ...marker, Origin: 'https://other.example' }, { ...marker, 'Sec-Fetch-Site': 'cross-site' }]) {
    assert.equal((await request(events, { headers })).status, 403)
  }
  assert.equal((await request(events, { headers: marker, method: 'POST' })).status, 404)
  assert.equal(await (await request(events, { headers: marker })).json(), 1)
  const first = await request('/')
  assert.match(first.headers.get('content-security-policy'), /default-src 'self'/u)
  assert.match(await first.text(), /First.*\/_rstack\/reload\.js\?generation=1/u)
  active = { id: 2, staticFiles: page('<p>Second</p>') }
  assert.equal(await (await request(events, { headers: marker })).json(), 2)
  assert.match(await (await request('/')).text(), /Second.*\/_rstack\/reload\.js\?generation=2/u)
  assert.equal((await request('/_rstack/reload.js?generation=2')).status, 200)
})

test('static output preserves its allowlist and aggregate byte limit', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-static-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), 'page')
  await writeFile(join(root, 'ignored.txt'), 'ignored')
  await symlink('index.html', join(root, 'linked.html'))
  assert.deepEqual([...await collectStaticFiles(root)].map(([path]) => path), ['/index.html'])

  const large = Buffer.alloc(17 * 1024 * 1024)
  await writeFile(join(root, 'a.js'), large)
  await writeFile(join(root, 'b.js'), large)
  await assert.rejects(collectStaticFiles(root), /exceeds 32 MiB/u)
})

test('gateway permits exact paths and sends a function a call pass, never the actor credential', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-test-'))
  t.after(() => rm(root, { recursive: true }))
  const publicDirectory = join(root, 'public')
  await mkdir(publicDirectory)
  await writeFile(join(publicDirectory, 'page.html'), '<p>Real page</p>')
  let upstreamCount = 0
  let productCount = 0
  let token = 'Bearer synthetic.actor.token'
  const privateHost = await startFunctionHost(new Map([
    ['renew', async (request) => {
      upstreamCount++
      assert.equal(request.headers.get('authorization'), null)
      assert.equal(request.headers.get('cookie'), null)
      assert.equal(request.headers.get('x-registry-preview-function'), null)
      assert.match(request.headers.get('registry-call-pass'), /^rsp1_[a-z2-7]{8}_[A-Za-z0-9_-]{43}$/u)
      assert.equal(callerVia(request.headers.get('registry-call-caller')), 'page')
      assert.equal(request.headers.get('registry-function-outcome'), null)
      if (request.headers.get('x-fixture-refusal') === '1') {
        return new Response('Nothing was written', { status: 502, headers: { 'registry-function-outcome': 'not-written' } })
      }
      return new Response('renewed')
    }],
  ]), {
    authorize: request => request.headers.get('x-registry-preview-function') === 'test-only-function-key' && 'gateway',
    coordinatorOnly: new Set(), machineFunctions: new Set(),
  })
  t.after(() => privateHost.close())
  const product = createServer((request, response) => {
    productCount++
    const headersValid = request.headers.authorization === token && request.headers.cookie === undefined
    const url = new URL(request.url, 'http://127.0.0.1')
    response.writeHead(headersValid ? 200 : 400).end(url.searchParams.get('accessProfile'))
  })
  await new Promise(resolve => product.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => product.close(resolve)))
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'licenses', profile: 'holder',
    breg: 'http://127.0.0.1:' + product.address().port, application: privateHost.origin,
    functionKey: 'test-only-function-key',
    authorization: () => token, publicDirectory,
    preview: { page: '/page.html', breg: { get: ['/v1/records/licenses/{recordId}'], post: [] }, functions: ['renew'] },
    person: pagePerson,
  })
  t.after(() => gateway.close())
  const headers = { origin: gateway.origin, 'registry-client': 'page', authorization: 'Bearer browser.value', cookie: 'Registry-Session=browser' }
  const endpoint = gateway.origin + '/api/functions/renew'
  assert.equal((await fetch(gateway.origin + '/_rstack/ready')).status, 204)
  assert.equal(await (await fetch(gateway.origin)).text(), '<p>Real page</p>')
  assert.equal((await fetch(endpoint, { method: 'POST' })).status, 403)
  assert.equal((await fetch(endpoint, { method: 'POST', headers: { ...headers, origin: 'https://other.invalid' } })).status, 403)
  const wrongHost = await new Promise((resolve, reject) => {
    request(endpoint, { method: 'POST', headers: { ...headers, host: 'wrong.invalid' } }, response => {
      response.resume()
      resolve(response.statusCode)
    }).on('error', reject).end()
  })
  assert.equal(wrongHost, 403)
  assert.equal((await fetch(gateway.origin + '/api/functions/unknown', { method: 'POST', headers })).status, 404)
  assert.equal((await fetch(gateway.origin + '/registry/licenses/v1/records/licenses/extra/path', { headers })).status, 404)
  const record = gateway.origin + '/registry/licenses/v1/records/licenses/00000000-0000-0000-0000-000000000001'
  assert.equal((await fetch(record + '?accessProfile=other', { headers })).status, 403)
  assert.equal((await fetch(record + '?accessProfile=holder&accessProfile=other', { headers })).status, 403)
  const allowedRecord = await fetch(record, { headers })
  assert.equal(allowedRecord.status, 200)
  assert.equal(await allowedRecord.text(), 'holder')
  assert.equal(productCount, 1)
  assert.equal((await fetch(endpoint, { method: 'POST', headers, body: 'a'.repeat(maxRequestBodySize + 1) })).status, 413)
  const privateRoute = privateHost.origin + '/functions/renew'
  assert.equal((await fetch(privateRoute, { method: 'POST' })).status, 401)
  assert.equal((await fetch(privateRoute, { method: 'POST', headers: { authorization: token } })).status, 401)
  assert.equal(await (await fetch(endpoint, { method: 'POST', headers })).text(), 'renewed')
  token = 'Bearer synthetic.rotated.token'
  assert.equal(await (await fetch(endpoint, { method: 'POST', headers })).text(), 'renewed')
  const refused = await fetch(endpoint, { method: 'POST', headers: {
    ...headers, 'registry-function-outcome': 'unknown', 'x-fixture-refusal': '1',
  } })
  assert.equal(refused.status, 502)
  assert.equal(refused.headers.get('registry-function-outcome'), 'not-written')
  assert.equal(await refused.text(), 'Nothing was written')
  assert.equal(upstreamCount, 3)
})

test('build refuses a changed declaration or a linked function before staging', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-test-'))
  t.after(() => rm(root, { recursive: true }))
  const file = join(root, 'service.yaml')
  const project = join(root, 'native')
  const ui = join(root, 'web')
  const functionDirectory = join(root, 'functions', 'renew')
  const entry = join(functionDirectory, 'index.ts')
  await mkdir(project)
  await mkdir(ui)
  await mkdir(functionDirectory, { recursive: true })
  await writeFile(file, 'changed declaration')
  await writeFile(entry, 'export default () => {}')
  const plan = {
    file, workspaceRoot: root, declarationDigest: 'original',
    product: { id: 'licenses', project, profile: 'holder' },
    ui: { project: ui, output: join(ui, 'dist') },
    functions: { renew: entry },
    preview: { page: '/preview.html', breg: {}, functions: ['renew'] },
    functionProducts: { renew: ['licenses'] },
  }
  await assert.rejects(buildPreview(plan, join(root, 'artifact')), /declaration changed/i)
  const linked = join(root, 'functions', 'linked')
  await mkdir(linked)
  const external = join(root, 'other.ts')
  await writeFile(external, 'export default () => {}')
  await symlink(external, join(linked, 'index.ts'))
  await assert.rejects(buildPreview({
    ...plan, functions: { linked: join(linked, 'index.ts') },
    preview: { ...plan.preview, functions: ['linked'] },
  }, join(root, 'artifact')), /source resolves outside/i)
})

test('preview build and run serve a page only page functions, and Coordinator only machine functions', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-preview-selection-')))
  t.after(() => rm(root, { recursive: true }))
  const file = join(root, 'service.yaml')
  const ui = join(root, 'web')
  const artifact = join(root, 'artifact')
  const generator = join(root, 'generator')
  await mkdir(join(ui, 'src'), { recursive: true })
  await mkdir(join(ui, 'public'))
  await writeFile(file, 'fixture declaration')
  await writeFile(join(ui, 'src', 'page.ts'), 'document.title = "Preview"')
  await writeFile(join(ui, 'public', 'index.html'), '<script src="/app.js"></script>')
  await writeFile(generator, '#!/usr/bin/env bash\nset -euo pipefail\n', { mode: 0o700 })
  const functions = {}
  for (const name of ['draft', 'publish', 'unused']) {
    const directory = join(root, 'functions', name)
    await mkdir(directory, { recursive: true })
    functions[name] = join(directory, 'index.ts')
    await writeFile(functions[name], 'export default { name: ' + JSON.stringify(name)
      + ', handle: async () => new Response(null), notStarted: () => Response.json({ code: "function.not-started" }, { status: 503, headers: { "retry-after": "1" } }) }')
  }
  const plan = {
    file, workspaceRoot: root, declarationDigest: createHash('sha256').update('fixture declaration').digest('hex'),
    product: { id: 'permits', member: 'permits', project: root, profile: 'reader', audience: 'urn:preview' },
    ui: { project: ui, output: join(ui, 'dist') }, functions,
    preview: { page: '/', functions: ['draft'], coordinatorFunctions: ['publish'], actor: 'reader', breg: {} },
    functionProducts: { draft: ['permits'], publish: [] },
    machineFunctions: ['publish'],
    serviceId: 'permit-service',
    manifestFunctions: [manifestItem('draft'), manifestItem('publish')],
  }
  const coordinatorArtifact = join(root, 'coordinator-artifact')
  const execPath = process.execPath
  process.execPath = generator
  try {
    await buildPreview(plan, artifact)
    const coordinatorOnly = {
      ...plan, preview: { ...plan.preview, functions: [] }, functionProducts: { publish: [] }, manifestFunctions: [manifestItem('publish')],
    }
    await buildPreview(coordinatorOnly, coordinatorArtifact)
    const coordinatorManifest = JSON.parse(await readFile(join(coordinatorArtifact, 'manifest.json'), 'utf8'))
    assert.deepEqual(coordinatorManifest.functions, [manifestItem('publish')])
    assert.deepEqual(coordinatorManifest.machineFunctions, ['publish'])
    await assert.rejects(buildPreview({
      ...coordinatorOnly, preview: { ...coordinatorOnly.preview, coordinatorFunctions: ['unlisted'] },
    }, join(root, 'invalid-artifact')), /Declare each preview function in the service inventory/u)
  } finally {
    process.execPath = execPath
  }
  const manifest = JSON.parse(await readFile(join(artifact, 'manifest.json'), 'utf8'))
  assert.deepEqual(manifest.functions, [manifestItem('draft'), manifestItem('publish')])
  assert.deepEqual(manifest.machineFunctions, ['publish'])
  assert.deepEqual((await readdir(join(artifact, 'functions'))).sort(), ['draft.mjs', 'publish.mjs'])
  const args = generatorArguments(plan, join(artifact, 'project'))
  assert.deepEqual(args.filter((_, index) => args[index - 1] === '--preview-function'), ['draft=permits:breg'])
  assert.deepEqual(args.filter((_, index) => args[index - 1] === '--preview-machine-function'), ['publish'])
  // A function only machines call has no person to act as on a product.
  assert.throws(() => generatorArguments({ ...plan, functionProducts: { draft: ['permits'], publish: ['permits'] } },
    join(artifact, 'project')), /Function publish has no person caller, so it declares no products to act on as its caller\./u)

  // Reserve distinct addresses as the runner does before it launches the artifact.
  const reservations = [createServer(), createServer(), createServer()]
  await Promise.all(reservations.map(server => new Promise(resolve => server.listen(0, '127.0.0.1', resolve))))
  const [port, hostPort, bregPort] = reservations.map(server => server.address().port)
  const origin = 'http://127.0.0.1:' + port
  const runFile = join(root, 'application-run.json')
  const configFile = join(root, 'config.json')
  const authorizationFile = join(root, 'authorization')
  const keyFile = join(root, 'function-host-key')
  const key = 'synthetic-run-function-host-key-0123456789'
  const run = {
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin, port, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:' + bregPort, audience: plan.product.audience },
    preview: {
      productId: 'permits', profile: 'reader', declarationDigest: plan.declarationDigest,
      authorizationFile, functionHost: { port: hostPort, keyFile },
      people: { reader: { subject: 'reader-subject', issuer: 'https://issuer.example' } },
    },
  }
  try {
    await writeFile(authorizationFile, 'Authorization: Bearer synthetic.actor.token\n', { mode: 0o600 })
    await writeFile(keyFile, key + '\n', { mode: 0o600 })
    await writeFile(runFile, JSON.stringify(run))
    const prepared = await configure({ artifact: manifest, deployment: file, runFile })
    await writeFile(configFile, JSON.stringify(prepared))
  } finally {
    await Promise.all(reservations.map(server => new Promise(resolve => server.close(resolve))))
  }
  // The strict launch must refuse on a host without Bubblewrap.
  const sandboxReceipt = join(root, 'function-sandbox.json')
  const noBubblewrap = { PATH: root }
  const unavailable = process.platform === 'linux' ? 'bubblewrap-missing' : 'requires-linux'
  async function refuseStrict(availability, path = root) {
    const strict = spawn(process.execPath, [join(artifact, 'run.mjs')], {
      cwd: root,
      env: { ...process.env, PATH: path, [configEnvironment]: configFile, RSTACK_PREVIEW_REQUIRE_SANDBOX: '1' },
      timeout: 5000, stdio: ['ignore', 'ignore', 'pipe'],
    })
    let strictError = ''
    strict.stderr.setEncoding('utf8').on('data', chunk => { strictError += chunk })
    const [strictCode] = await once(strict, 'close')
    assert.equal(strictCode, 1)
    assert.match(strictError, /require.*Linux.*Bubblewrap/u)
    assert.deepEqual(JSON.parse(await readFile(sandboxReceipt, 'utf8')), { availability })
    assert.equal((await stat(sandboxReceipt)).mode & 0o777, 0o600)
    await assert.rejects(stat(join(root, 'application-preview-function-origin')), { code: 'ENOENT' })
    await rm(sandboxReceipt)
  }
  await refuseStrict(unavailable)
  if (process.platform === 'linux') {
    await mkdir(join(root, 'bwrap'))
    await refuseStrict('bubblewrap-missing')
    await rm(join(root, 'bwrap'), { recursive: true })
    await writeFile(join(root, 'bwrap'), '#!/bin/bash\nset -euo pipefail\nexit 1\n', { mode: 0o700 })
    await refuseStrict('bubblewrap-missing', '')
    await refuseStrict('bubblewrap-unavailable')
    await writeFile(join(root, 'bwrap'), '#!/bin/bash\nset -euo pipefail\nexec /bin/sleep 30\n')
    await refuseStrict('bubblewrap-unavailable')
    await rm(join(root, 'bwrap'))
  }
  // The run refuses a function module that is not the binding of the function its folder names, and
  // a bundle whose functions name no service.
  const unnamed = JSON.stringify({ ...JSON.parse(await readFile(join(artifact, 'manifest.json'), 'utf8')), serviceId: undefined })
  for (const [module, message, file = join('functions', 'draft.mjs')] of [
    ['export default { name: "publish", handle() {}, notStarted() {} }',
      'functions/draft/index.ts defines "publish". The name given to defineFunction must be its folder name.'],
    ['export default () => () => new Response(null)', 'functions/draft/index.ts must export default defineFunction("draft", handler).'],
    ['throw new Error("Synthetic initialization refusal.")',
      'Cannot initialize preview function draft. Check functions/draft/index.ts.'],
    [unnamed, 'The preview bundle names no service ID for its functions.', 'manifest.json'],
  ]) {
    const broken = join(root, 'broken-artifact')
    await rm(broken, { recursive: true, force: true })
    await cp(artifact, broken, { recursive: true })
    await writeFile(join(broken, file), module)
    const failing = spawn(process.execPath, [join(broken, 'run.mjs')], {
      env: { ...process.env, [configEnvironment]: configFile }, stdio: ['ignore', 'ignore', 'pipe'],
    })
    let output = ''
    failing.stderr.setEncoding('utf8').on('data', chunk => { output += chunk })
    const [code] = await once(failing, 'close')
    assert.deepEqual([code, output.trim()], [1, message])
    if (file !== 'manifest.json') await rm(sandboxReceipt)
  }

  const launch = extra => spawn(process.execPath, [join(artifact, 'run.mjs')], {
    env: { ...process.env, [configEnvironment]: configFile, ...extra }, stdio: ['ignore', 'ignore', 'pipe'],
  })
  const ready = async runner => {
    for (let attempt = 0; attempt < 200 && runner.exitCode === null; attempt++) {
      const response = await fetch(origin + healthPath, { signal: AbortSignal.timeout(250) }).catch(() => undefined)
      if (response?.ok) return true
      await delay(25)
    }
    return false
  }
  const runner = launch(noBubblewrap)
  let stderr = ''
  runner.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk })
  const finished = once(runner, 'close')
  try {
    assert.equal(await Promise.race([ready(runner), finished.then(() => false)]), true, stderr)
    assert.deepEqual(JSON.parse(await readFile(sandboxReceipt, 'utf8')), { availability: unavailable })
    const call = async (name, headers) =>
      (await fetch('http://127.0.0.1:' + hostPort + '/functions/' + name, { method: 'POST', headers })).status
    const page = { authorization: 'Bearer synthetic.actor.token', 'x-registry-preview-function': key }
    const coordinator = { authorization: 'Bearer ' + key }
    // The page reaches only its own function, and Coordinator only the function that declares a machine caller.
    assert.deepEqual([await call('draft', page), await call('publish', page)], [200, 404])
    assert.deepEqual([await call('publish', coordinator), await call('draft', coordinator)], [200, 404])
    const pageCall = headers => fetch(origin + '/api/functions/draft', { headers: { 'registry-client': 'page', ...headers } })
    assert.equal(await (await pageCall()).text(), '')
    const generation = join(root, 'generation-2')
    const nextPlan = { ...plan, manifestFunctions: [{ ...manifestItem('draft'), timeoutSeconds: 2 }, manifestItem('publish')] }
    const originalExec = process.execPath
    process.execPath = generator
    try {
      await writeFile(join(ui, 'src', 'page.ts'), 'this is intentionally invalid TypeScript')
      await writeFile(join(ui, 'src', 'label.ts'), 'export const label = "new "')
      await writeFile(join(ui, 'src', 'budget.ts'), 'export type Budget = { timeoutSeconds: number }')
      await writeFile(functions.draft, `import { label } from '../../web/src/label.ts'
        import type { Budget } from '../../web/src/budget.ts'
        export default { name: 'draft', notStarted() {},
        handle(_request: Request, host: { limits: Budget }) {
          return new Response(label + host.limits.timeoutSeconds)
        } }`)
      await assert.rejects(buildPreview(nextPlan, join(root, 'failed-built-generation'), { generation: true }), /TS1005/u)
      await buildPreview(nextPlan, join(root, 'forwarded-function-generation'), { generation: true, devUi: true })
      await writeFile(join(ui, 'src', 'page.ts'), 'document.title = "Updated preview"')
      await writeFile(join(ui, 'public', 'index.html'), '<p>Updated preview</p><script src="/app.js"></script>')
      await buildPreview(nextPlan, generation, { generation: true })
    } finally {
      process.execPath = originalExec
    }
    assert.ok(!(await readdir(generation)).includes('run.mjs'))
    const publish = async manifest => {
      const temporary = join(root, 'pointer.tmp')
      await writeFile(temporary, JSON.stringify(manifest), { mode: 0o600 })
      await rename(temporary, join(root, 'functions-generation.json'))
    }
    await publish({ generation: 2 })
    let receipt
    for (let attempt = 0; attempt < 100 && !receipt; attempt++) {
      receipt = await readFile(join(root, 'functions-active.json'), 'utf8').then(JSON.parse, () => undefined)
      if (!receipt) await delay(10)
    }
    assert.equal(receipt?.generation, 2)
    assert.equal(receipt?.attempted, 2)
    assert.equal(receipt?.startupFailed, false)
    assert.ok(receipt?.lastReload > 0)
    assert.equal(await (await pageCall()).text(), 'new 2')
    assert.equal(await (await pageCall({ 'x-registry-preview-generation': '1' })).text(), 'new 2')
    const events = async () => (await fetch(origin + '/_rstack/events', { headers: { 'Registry-Client': 'page' } })).json()
    assert.equal(await events(), 2)
    assert.match(await (await fetch(origin)).text(), /Updated preview.*generation=2/u)
    assert.deepEqual(JSON.parse(await readFile(join(generation, 'function-inputs.json'), 'utf8')),
      ['functions/draft/index.ts', 'functions/publish/index.ts', 'web/src/budget.ts', 'web/src/label.ts', 'web/src/page.ts'])
    const brokenGeneration = join(root, 'generation-3')
    await cp(generation, brokenGeneration, { recursive: true, verbatimSymlinks: true })
    await writeFile(join(brokenGeneration, manifest.staticOutput, 'index.html'), '<p>Unaccepted preview</p>')
    await writeFile(join(brokenGeneration, 'functions', 'draft.mjs'), 'export default {')
    await publish({ generation: 3 })
    for (let attempt = 0; attempt < 200 && receipt.attempted !== 3; attempt++) {
      await delay(10)
      receipt = JSON.parse(await readFile(join(root, 'functions-active.json'), 'utf8'))
    }
    assert.equal(receipt.attempted, 3)
    assert.equal(receipt.generation, 2)
    assert.equal(receipt.startupFailed, true)
    assert.equal(await events(), 2)
    assert.match(await (await fetch(origin)).text(), /Updated preview.*generation=2/u)
    assert.equal(await (await pageCall()).text(), 'new 2')
    const error = 'serving the last good build: functions/draft/index.ts:7 TS1005'
    await publish({ generation: 4, error: { file: 'functions/draft/index.ts', line: 7, message: 'TS1005' } })
    for (let attempt = 0; attempt < 100 && !stderr.includes(error); attempt++) await delay(25)
    assert.ok(stderr.includes(error))
    assert.equal(await (await pageCall()).text(), 'new 2')
    for (let attempt = 0; attempt < 100 && stderr.split(error).length < 3; attempt++) await delay(10)
    assert.equal(stderr.split(error).length, 3)
  } finally {
    runner.kill()
    await finished
  }
  await rm(join(root, 'application-preview-function-origin'))
  await rm(sandboxReceipt)
  const staged = join(root, 'pointer.tmp')
  await writeFile(staged, JSON.stringify({ generation: 2 }), { mode: 0o600 })
  await rename(staged, join(root, 'functions-generation.json'))
  const scripted = launch({ RSTACK_PREVIEW_NO_WATCH: '1' })
  const scriptedFinished = once(scripted, 'close')
  try {
    assert.equal(await Promise.race([ready(scripted), scriptedFinished.then(() => false)]), true)
    await delay(750)
    const result = await fetch(origin + '/api/functions/draft', { headers: { 'registry-client': 'page' } })
    assert.deepEqual([result.status, await result.text()], [200, ''])
  } finally {
    scripted.kill()
    await scriptedFinished
  }
})

test('a run gives each function only its declared secrets, connections and products', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-preview-secrets-')))
  t.after(() => rm(root, { recursive: true }))
  const file = join(root, 'service.yaml')
  const ui = join(root, 'web')
  const artifact = join(root, 'artifact')
  const generator = join(root, 'generator')
  await mkdir(join(ui, 'src'), { recursive: true })
  await mkdir(join(ui, 'public'))
  await writeFile(file, 'fixture declaration')
  await writeFile(join(ui, 'src', 'page.ts'), 'document.title = "Preview"')
  await writeFile(join(ui, 'public', 'index.html'), '<script src="/app.js"></script>')
  await writeFile(generator, '#!/usr/bin/env bash\nset -euo pipefail\nprintf "%s\\n" "$@" > "$(dirname "$0")/generator-arguments"\n', { mode: 0o700 })
  const draftBarrier = Promise.withResolvers()
  const passBarrier = Promise.withResolvers()
  const entered = Promise.withResolvers()
  const held = Promise.withResolvers()
  let heldCalls = 0
  const barriers = createServer(async (request, response) => {
    if (request.url === '/draft') {
      entered.resolve()
      await draftBarrier.promise
    } else {
      if (++heldCalls === 16) held.resolve()
      await passBarrier.promise
    }
    response.writeHead(204).end()
  })
  await new Promise(resolve => barriers.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => barriers.close(resolve)))
  const barrier = 'http://127.0.0.1:' + barriers.address().port
  const functions = {}
  for (const name of ['draft', 'publish', 'hold']) {
    const directory = join(root, 'functions', name)
    await mkdir(directory, { recursive: true })
    functions[name] = join(directory, 'index.ts')
    // Each function answers with what the run's host gives it, the call's caller and time left, the
    // path it sees, and the scheme of its own module URL: the run loads each function from its file.
    // Read the upload before answering, as the generated binding does. An unread upload can
    // stall the next request on the host's HTTP connection. Release the pass
    // when this handler finishes so completed calls do not hold a slot.
    await writeFile(functions[name], 'export default { name: ' + JSON.stringify(name) + ','
      + ' notStarted: () => Response.json({ code: "function.not-started" }, { status: 503, headers: { "retry-after": "1" } }),'
      + ' handle: async (request: Request, host: { secrets: object; productsUrl: string; limits: object; declarationDigest: string;'
      + ' bundleDigest: string; serviceId: string; connections: object; dev?: object; log: (line: object) => void }) => {'
      + ' const received = (await request.arrayBuffer()).byteLength;'
      + ' if (request.headers.get("x-fixture-diagnostic") === "1") {'
      + ' const url = (host.connections as any).ledger.url;'
      + ' const { username, password } = new URL(url);'
      + ' const secret = (host.secrets as any)["sms-api-key"];'
      + ' host.log({ level: "warn", function: "draft", message: [url, encodeURIComponent(url),'
      + ' username, decodeURIComponent(username), password, decodeURIComponent(password),'
      + ' encodeURIComponent(password), secret, encodeURIComponent(secret)].join(" / ") });'
      + ' }'
      + ' if (request.headers.get("x-fixture-hold") === "1") await fetch(' + JSON.stringify(barrier + '/draft') + ');'
      + (name === 'hold' ? ' await fetch(' + JSON.stringify(barrier + '/pass') + ');' : '')
      + ' const pass = request.headers.get("registry-call-pass");'
      + ' if (pass) await fetch("http://" + host.productsUrl + "/registry-call-pass",'
      + ' { method: "DELETE", headers: { authorization: "Bearer " + pass } });'
      + ' return Response.json({ secrets: host.secrets, connections: host.connections,'
      + ' productsUrl: host.productsUrl, limits: host.limits, digests: [host.declarationDigest, host.bundleDigest, host.serviceId],'
      + ' dev: host.dev, caller: request.headers.get("registry-call-caller"),'
      + ' timeout: Number(request.headers.get("registry-call-timeout")), path: new URL(request.url).pathname,'
      + ' handoff: { options: Object.keys(host).sort(),'
      + ' args: (globalThis as any).process.argv.slice(2), argv: (globalThis as any).process.execArgv,'
      + ' environment: Object.keys((globalThis as any).process.env).filter(key =>'
      + ' (globalThis as any).process.platform !== "darwin" || key !== "__CF_USER_TEXT_ENCODING"),'
      + ' authorization: request.headers.has("authorization") },'
      + ' module: new URL(import.meta.url).protocol }, { headers: { "x-fixture-request-bytes": String(received) } }) } }')
  }
  const plan = {
    file, workspaceRoot: root, declarationDigest: createHash('sha256').update('fixture declaration').digest('hex'),
    product: { id: 'permits', member: 'permits', project: root, profile: 'reader', audience: 'urn:preview' },
    routeProducts: [{ id: 'review', kind: 'casework', audience: 'urn:review' }],
    ui: { project: ui, output: join(ui, 'dist') }, functions,
    preview: {
      page: '/', functions: ['draft', 'hold'], coordinatorFunctions: ['publish'], actor: 'officer', breg: {},
      functionActors: { draft: ['officer'], hold: ['officer'] },
    },
    functionProducts: { draft: ['permits', 'review'], publish: [], hold: [] },
    machineFunctions: ['draft', 'publish'],
    serviceId: 'permit-service',
    connections: { ledger: { kind: 'postgres' }, mainframe: { kind: 'tcp' }, unused: { kind: 'tcp' } },
    manifestFunctions: [
      { ...manifestItem('draft'), secrets: ['sms-api-key'], timeoutSeconds: 20, bodyBytes: 2 * 1024 * 1024,
        concurrency: { perCaller: 1, total: 2 }, connections: [{ name: 'ledger', kind: 'postgres' }] },
      { ...manifestItem('publish'), secrets: ['signing_key'], timeoutSeconds: 120,
        connections: [{ name: 'mainframe', kind: 'tcp' }] },
      { ...manifestItem('hold'), timeoutSeconds: 20, concurrency: { perCaller: 17, total: 17 } },
    ],
  }
  for (const [name, limits] of [
    ['draft', { timeoutSeconds: 0 }], ['draft', { timeoutSeconds: 61 }],
    ['publish', { timeoutSeconds: 901 }], ['publish', { timeoutSeconds: 1.5 }],
    ['publish', { timeoutSeconds: '10' }], ['draft', { bodyBytes: 0 }], ['draft', { bodyBytes: 8_388_609 }],
    ['draft', { concurrency: { perCaller: 2, total: 1 } }], ['draft', { concurrency: { perCaller: 65, total: 70 } }],
    ['draft', { concurrency: { perCaller: 8, total: 257 } }],
  ]) {
    const manifestFunctions = plan.manifestFunctions.map(item => item.id === name ? { ...item, ...limits } : item)
    await assert.rejects(buildPreview({ ...plan, manifestFunctions }, join(root, 'refused')),
      /Expected one manifest item with valid timeout, body size and concurrency limits/u)
  }
  for (const machineFunctions of ['publish', [], ['draft'], ['publish', 'publish'], ['publish', 'unlisted'], [7]]) {
    await assert.rejects(buildPreview({ ...plan, machineFunctions }, join(root, 'refused')),
      /Expected the served functions Coordinator may call, each once and with every function no page calls\./u,
      JSON.stringify(machineFunctions))
  }
  for (const functionActors of [[], { publish: ['officer'] }, { unlisted: ['officer'] }, { draft: 'officer' },
    { draft: ['applicant'] }, { draft: ['officer', 'officer'] }]) {
    await assert.rejects(buildPreview({ ...plan, preview: { ...plan.preview, functionActors } }, join(root, 'refused')),
      /Expected the preview actors each page function admits, by function name\./u, JSON.stringify(functionActors))
  }
  await assert.rejects(buildPreview({ ...plan, functionProducts: { ...plan.functionProducts, publish: ['elsewhere'] } },
    join(root, 'refused')), /declares a product the service does not run/u)
  await assert.rejects(buildPreview({ ...plan, functionProducts: { ...plan.functionProducts, unlisted: ['permits'] } },
    join(root, 'refused')), /declares products for a function the preview does not serve/u)
  for (const functionProducts of [undefined, { publish: [] }]) {
    await assert.rejects(buildPreview({ ...plan, functionProducts }, join(root, 'refused')),
      /The plan names no products for a function the preview serves\./u, JSON.stringify(functionProducts))
  }
  const execPath = process.execPath
  process.execPath = generator
  try {
    await buildPreview(plan, artifact)
  } finally {
    process.execPath = execPath
  }
  const manifest = JSON.parse(await readFile(join(artifact, 'manifest.json'), 'utf8'))
  assert.deepEqual(manifest.connections, plan.connections)
  assert.deepEqual(manifest.functions.map(item => item.connections),
    [[{ name: 'ledger', kind: 'postgres' }], [{ name: 'mainframe', kind: 'tcp' }], undefined])
  assert.deepEqual(manifest.functionProducts, { draft: ['permits', 'review'], publish: [], hold: [] })
  assert.deepEqual(manifest.machineFunctions, ['draft', 'publish'])
  // Each served function's timeout, as the plan declares it.
  assert.equal(Object.hasOwn(manifest, 'functionTimeouts'), false)
  // The generated client includes a typed client for each product kind a function declares.
  const generatorArgs = (await readFile(join(root, 'generator-arguments'), 'utf8')).trim().split('\n')
  assert.deepEqual(generatorArgs.slice(generatorArgs.indexOf('--products'), generatorArgs.indexOf('--products') + 2), ['--products', 'casework'])
  assert.deepEqual(generatorArgs.filter((_, index) => generatorArgs[index - 1] === '--preview-function'),
    ['draft=permits:breg,review:casework', 'hold'])
  assert.deepEqual(generatorArgs.filter((_, index) => generatorArgs[index - 1] === '--preview-machine-function'), ['publish'])
  assert.deepEqual(generatorArgs.filter((_, index) => generatorArgs[index - 1] === '--preview-function-connections'),
    plan.manifestFunctions.filter(item => item.connections).map(item => item.id + '=' + JSON.stringify(item.connections)))

  const reservations = [createServer(), createServer(), createServer()]
  await Promise.all(reservations.map(server => new Promise(resolve => server.listen(0, '127.0.0.1', resolve))))
  const [port, hostPort, bregPort] = reservations.map(server => server.address().port)
  const origin = 'http://127.0.0.1:' + port
  const runFile = join(root, 'application-run.json')
  const configFile = join(root, 'config.json')
  const authorizationFile = join(root, 'authorization')
  const keyFile = join(root, 'function-host-key')
  const key = 'synthetic-run-function-host-key-0123456789'
  const secret = async (name, value, mode = 0o600) => {
    const path = join(root, name)
    await writeFile(path, value, { mode })
    return path
  }
  const username = 'fixture+user'
  const password = 'fixture@:/%2F'
  const caFile = join(root, 'postgres ca.crt')
  const databaseUrl = 'postgresql://fixture%2Buser:fixture%40%3A%2F%252F@127.0.0.1:12345/ledger?sslmode=verify-full&sslrootcert='
    + encodeURIComponent(caFile)
  await writeFile(caFile, 'fixture CA', { mode: 0o600 })
  const ledgerMapping = {
    kind: 'postgres', port: 12345, database: 'ledger', caFile,
    credentialFile: await secret('connection-ledger', JSON.stringify({ user: username, password })),
  }
  const tcp = { kind: 'tcp', host: '127.0.0.1', port: 3270 }
  const run = {
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin, port, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:' + bregPort, audience: plan.product.audience },
    preview: {
      productId: 'permits', profile: 'reader', declarationDigest: plan.declarationDigest,
      authorizationFile, functionHost: { port: hostPort, keyFile },
      functionSecrets: {
        draft: { 'sms-api-key': await secret('draft-api-key', 'draft secret#\n') },
        publish: { signing_key: await secret('publish-signing-key', 'publish-secret') },
      },
      functionConnections: {
        ledger: ledgerMapping,
        mainframe: tcp,
      },
      people: { officer: { subject: 'officer-subject', issuer: 'https://issuer.example' } },
    },
  }
  try {
    await writeFile(authorizationFile, 'Authorization: Bearer synthetic.actor.token\n', { mode: 0o600 })
    await writeFile(keyFile, key + '\n', { mode: 0o600 })
    await writeFile(runFile, JSON.stringify(run))
    for (const connections of [
      { ...manifest.connections, unused: { kind: 'udp' } },
      { ...manifest.connections, unused: { kind: 'tcp', extra: true } },
      { ...manifest.connections, 'unused-': { kind: 'tcp' } },
      null, [],
    ]) {
      await assert.rejects(configure({ artifact: { ...manifest, connections }, deployment: file, runFile }),
        /manifest connections/u)
    }
    for (const [functionConnections, message] of [
      [{ ledger: run.preview.functionConnections.ledger }, /mainframe/u],
      [{ ...run.preview.functionConnections, mainframe: { ...tcp, port: 0 } }, /mainframe/u],
      [{ ...run.preview.functionConnections, ledger: { ...ledgerMapping, urlFile: join(root, 'retired-url') } }, /mapping for connection ledger/u],
    ]) {
      await writeFile(runFile, JSON.stringify({ ...run, preview: { ...run.preview, functionConnections } }))
      await assert.rejects(configure({ artifact: manifest, deployment: file, runFile }), message)
    }
    await writeFile(runFile, JSON.stringify(run))
    await chmod(ledgerMapping.credentialFile, 0o640)
    await assert.rejects(configure({ artifact: manifest, deployment: file, runFile }), /owner-only/u)
    await chmod(ledgerMapping.credentialFile, 0o600)
    const refusals = [
      [{ unlisted: { 'api-key': run.preview.functionSecrets.draft['sms-api-key'] } }, /secrets for a function the preview does not serve/u],
      [{ draft: { apiKey: run.preview.functionSecrets.draft['sms-api-key'] } }, /secret names/u],
      [{ draft: { '-api-key': run.preview.functionSecrets.draft['sms-api-key'] } }, /secret names/u],
      [{ draft: { 'api.key': run.preview.functionSecrets.draft['sms-api-key'] } }, /secret names/u],
      [{ draft: { 'api-key': 'relative-file' } }, /secret names/u],
      [{ draft: { 'sms-api-key': await secret('shared-secret', 'shared', 0o640) } }, /owner-only/u],
      [{ draft: { 'sms-api-key': join(artifact, 'manifest.json') } }, /owner-only/u],
      [{ draft: { 'sms-api-key': join(root, 'missing-secret') } }, /owner-only/u],
    ]
    for (const [functionSecrets, message] of refusals) {
      await writeFile(runFile, JSON.stringify({ ...run, preview: { ...run.preview, functionSecrets: { ...run.preview.functionSecrets, ...functionSecrets } } }))
      await assert.rejects(configure({ artifact: manifest, deployment: file, runFile }), message, JSON.stringify(functionSecrets))
    }
    for (const people of [
      [], { applicant: { subject: 'applicant', issuer: 'https://issuer.example' } }, { officer: 'officer-subject' },
      { officer: {} }, { officer: { issuer: 'https://issuer.example' } }, { officer: { subject: 'officer-subject' } },
      { officer: { subject: 7, issuer: 'https://issuer.example' } }, { officer: { subject: 'officer-subject', issuer: null } },
      { officer: { subject: '', issuer: 'https://issuer.example' } }, { officer: { subject: 'officer-subject', issuer: '' } },
      { officer: { subject: 'officer-subject', issuer: 'https://issuer.example', roles: ['officer'] } },
    ]) {
      await writeFile(runFile, JSON.stringify({ ...run, preview: { ...run.preview, people } }))
      await assert.rejects(configure({ artifact: manifest, deployment: file, runFile }),
        /Expected preview people as a subject and an issuer for actors the plan names\./u, JSON.stringify(people))
    }
    await writeFile(runFile, JSON.stringify({ ...run, preview: { ...run.preview, functionSecrets: null } }))
    await assert.rejects(configure({ artifact: manifest, deployment: file, runFile }),
      /Expected preview function secrets by function name/u)
    const missing = { publish: run.preview.functionSecrets.publish }
    await writeFile(runFile, JSON.stringify({ ...run, preview: { ...run.preview, functionSecrets: missing } }))
    await assert.rejects(configure({ artifact: manifest, deployment: file, runFile }),
      /Function draft declares secret sms-api-key, which has no development value/u)
    const extra = { ...run.preview.functionSecrets, draft: { ...run.preview.functionSecrets.draft,
      'unlisted-key': run.preview.functionSecrets.publish.signing_key } }
    await writeFile(runFile, JSON.stringify({ ...run, preview: { ...run.preview, functionSecrets: extra } }))
    await assert.rejects(configure({ artifact: manifest, deployment: file, runFile }), /draft does not declare secret unlisted-key/u)
    // The run's subject and issuer for the actor, with the actor as the sign-in kind.
    await writeFile(runFile, JSON.stringify(run))
    const named = await configure({ artifact: manifest, deployment: file, runFile })
    assert.deepEqual(functionPerson(named.preview, 'officer'),
      { subject: 'officer-subject', issuer: 'https://issuer.example', signInKind: 'officer' })
    assert.deepEqual(functionPerson(named.preview, 'applicant'), null)
    await writeFile(runFile, JSON.stringify(run))
    const prepared = JSON.stringify(await configure({ artifact: manifest, deployment: file, runFile }))
    assert.ok([databaseUrl, username, password].every(value => !prepared.includes(value)),
      'the prepared run persisted a credential')
    await writeFile(configFile, prepared)
  } finally {
    await Promise.all(reservations.map(server => new Promise(resolve => server.close(resolve))))
  }

  const runner = spawn(process.execPath, [join(artifact, 'run.mjs')], {
    env: { ...process.env, PATH: root, [configEnvironment]: configFile }, stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  runner.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk })
  const finished = once(runner, 'close')
  try {
    const ready = async () => {
      for (let attempt = 0; attempt < 200 && runner.exitCode === null; attempt++) {
        const response = await fetch(origin + healthPath, { signal: AbortSignal.timeout(250) }).catch(() => undefined)
        if (response?.ok) return true
        await delay(25)
      }
      return false
    }
    assert.equal(await Promise.race([ready(), finished.then(() => false)]), true, stderr)
    // Each call's time left is its function's timeout, on the host and through the gateway.
    const decode = value => JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
    const coordinator = async name => {
      const answer = await fetch('http://127.0.0.1:' + hostPort + '/functions/' + name,
        { method: 'POST', headers: { authorization: 'Bearer ' + key } })
      assert.equal(answer.status, 200, name)
      const { caller, productsUrl, ...rest } = await answer.json()
      assert.match(productsUrl, /^127\.0\.0\.1:[0-9]+$/u)
      assert.deepEqual(decode(caller), { kind: 'service', via: 'coordinator', role: null, clientId: 'coordinator' })
      const expected = name === 'draft' ? 20_000 : 120_000
      assert.ok(rest.timeout > expected - 1000 && rest.timeout <= expected, String(rest.timeout))
      delete rest.timeout
      return rest
    }
    const host = (name, seconds) => ({
      limits: { timeoutSeconds: seconds, bodyBytes: name === 'draft' ? 2 * 1024 * 1024 : 1024 * 1024 }, digests: [plan.declarationDigest, '', 'permit-service'],
      dev: { showErrors: true }, path: '/api/functions/' + name, module: 'file:',
      handoff: { options: ['bundleDigest', 'connections', 'declarationDigest', 'dev', 'limits', 'log',
        'productsUrl', 'secrets', 'serviceId'], args: [], argv: [], environment: [], authorization: false },
    })
    const ledger = { ledger: { kind: 'postgres', url: databaseUrl } }
    assert.deepEqual(await coordinator('draft'),
      { ...host('draft', 20), secrets: { 'sms-api-key': 'draft secret#' }, connections: ledger })
    assert.deepEqual(await coordinator('publish'),
      { ...host('publish', 120), secrets: { signing_key: 'publish-secret' }, connections: { mainframe: tcp } })
    // A page call through the gateway names the person the run names for its actor.
    const page = await fetch(origin + '/api/functions/draft', { method: 'POST', headers: { origin, 'registry-client': 'page' } })
    assert.equal(page.status, 200)
    const { caller, timeout, productsUrl, ...rest } = await page.json()
    assert.ok(timeout > 19_000 && timeout <= 20_000, String(timeout))
    assert.match(productsUrl, /^127\.0\.0\.1:[0-9]+$/u)
    assert.deepEqual(decode(caller), { kind: 'person', via: 'page', person: {
      subject: 'officer-subject', issuer: 'https://issuer.example', signInKind: 'officer', claims: {},
    } })
    assert.deepEqual(rest, { ...host('draft', 20), secrets: { 'sms-api-key': 'draft secret#' }, connections: ledger })
    assert.ok(decodeURIComponent(new URL(rest.connections.ledger.url).password) === 'fixture@:/%2F')
    const call = (body, headers) => fetch(origin + '/api/functions/draft', {
      method: 'POST', headers: { origin, 'registry-client': 'page', connection: 'close', ...headers }, body,
    })
    const maximum = await call('a'.repeat(2 * 1024 * 1024))
    assert.equal(maximum.status, 200)
    assert.equal(maximum.headers.get('x-fixture-request-bytes'), String(2 * 1024 * 1024))
    await maximum.arrayBuffer()
    const oversized = await call('a'.repeat(2 * 1024 * 1024 + 1))
    assert.deepEqual([oversized.status, (await oversized.json()).code], [413, 'function.body-too-large'])
    const first = call('', { 'x-fixture-hold': '1' })
    try {
      await Promise.race([entered.promise, delay(3000).then(() => assert.fail('Draft did not enter the fixture barrier.'))])
      const refusal = await call('', { 'x-registry-preview-caller': 'page-supplied-key' })
      assert.deepEqual([refusal.status, refusal.headers.get('retry-after'), (await refusal.json()).code],
        [503, '1', 'function.not-started'])
      // Only one page call is active, so the Coordinator has a slot in the same function.
      await coordinator('draft')
      await coordinator('publish')
    } finally {
      draftBarrier.resolve()
      assert.equal((await first).status, 200)
    }
    assert.equal((await call('')).status, 200)

    const hold = () => fetch(origin + '/api/functions/hold', { headers: { 'registry-client': 'page' } })
    const activePasses = Array.from({ length: 16 }, hold)
    try {
      await Promise.race([held.promise, delay(3000).then(() => assert.fail('Calls did not enter the fixture barrier.'))])
      const refusal = await fetch(origin + '/api/functions/hold', {
        headers: { 'registry-client': 'page' }, signal: AbortSignal.timeout(2_000),
      })
      assert.deepEqual([refusal.status, refusal.headers.get('retry-after'), (await refusal.json()).code],
        [503, '1', 'session.busy'])
    } finally {
      passBarrier.resolve()
      assert.deepEqual(await Promise.all(activePasses.map(async pending => {
        const response = await pending
        await response.arrayBuffer()
        return response.status
      })), Array(16).fill(200))
    }
    const freed = await hold()
    assert.equal(freed.status, 200)
    await freed.arrayBuffer()
    const diagnostic = await call('', { 'x-fixture-diagnostic': '1' })
    assert.equal(diagnostic.status, 200)
    await diagnostic.arrayBuffer()

  } finally {
    runner.kill()
    await finished
  }
  const expectedLog = ['[redacted]', '[redacted]', encodeURIComponent(username), username, ...Array(5).fill('[redacted]')]
  assert.ok(stderr.trim() === 'Function draft call without an ID [warn]: ' + expectedLog.join(' / '),
    'the preview emitted an unredacted or unexpected diagnostic')
})

test('preview policy refuses invalid Coordinator-only selections', () => {
  const preview = { page: '/', functions: ['draft'], breg: {} }
  for (const coordinatorFunctions of ['publish', [null], ['publish', 'publish'], ['draft']]) {
    assert.throws(() => previewPolicy({ ...preview, coordinatorFunctions }), /distinct Coordinator-only function IDs/u)
  }
})

test('preview policy bounds the combined function selection', () => {
  const functions = Array.from({ length: 32 }, (_, index) => 'page-' + index)
  const coordinatorFunctions = Array.from({ length: 32 }, (_, index) => 'coordinator-' + index)
  const preview = { page: '/', functions, coordinatorFunctions, breg: {} }
  assert.equal(previewPolicy(preview).coordinatorFunctions.size, 32)
  assert.throws(() => previewPolicy({
    ...preview, coordinatorFunctions: [...coordinatorFunctions, 'over-limit'],
  }), /64-function limit/u)
})

test('each named Coordinator has its own function host credential and caller slot', async t => {
  const gateway = 'synthetic-gateway-key-0123456789abcdef'
  const keys = { east: 'synthetic-coordinator-east-0123456789', west: 'synthetic-coordinator-west-0123456789' }
  const pending = Promise.withResolvers()
  const entered = Promise.withResolvers()
  const host = await startFunctionHost(new Map([['renew', {
    async handle(request) {
      if (request.headers.get('x-hold') === '1') {
        entered.resolve()
        await pending.promise
      }
      return new Response(null, { status: 204 })
    },
    notStarted: () => new Response(null, { status: 503 }),
  }]]), {
    authorize: functionHostAuthorizer(gateway, keys), coordinatorOnly: new Set(), machineFunctions: new Set(['renew']),
    functionLimits: { renew: { timeoutSeconds: 10, bodyBytes: 4, concurrency: { perCaller: 1, total: 2 } } },
  })
  t.after(() => host.close())
  const call = (key, hold = false) => fetch(host.origin + '/functions/renew', {
    headers: { authorization: 'Bearer ' + key, ...(hold && { 'x-hold': '1' }) },
  })
  assert.equal((await call(gateway)).status, 401)
  const held = call(keys.east, true)
  try {
    await entered.promise
    assert.equal((await call(keys.east)).status, 503)
    assert.equal((await call(keys.west)).status, 204)
  } finally {
    pending.resolve()
    assert.equal((await held).status, 204)
  }
})

test('the function host gives verified machine client IDs distinct caller slots', async t => {
  const gatewayKey = 'synthetic-gateway-key-0123456789abcdef'
  const pending = Promise.withResolvers()
  const entered = Promise.withResolvers()
  const host = await startFunctionHost(new Map([['renew', {
    async handle(request) {
      if (request.headers.get('x-hold') === '1') {
        entered.resolve()
        await pending.promise
      }
      return new Response(null, { status: 204 })
    },
    notStarted: () => new Response(null, { status: 503 }),
  }]]), {
    authorize: functionHostAuthorizer(gatewayKey, {}), coordinatorOnly: new Set(), machineFunctions: new Set(['renew']),
    functionLimits: { renew: { timeoutSeconds: 10, bodyBytes: 4, concurrency: { perCaller: 1, total: 2 } } },
  })
  t.after(() => host.close())
  const call = (clientId, hold = false, pageKey = 'irrelevant') => fetch(host.origin + '/functions/renew', {
    headers: { 'x-registry-preview-function': gatewayKey, 'x-registry-preview-machine': '1',
      'x-registry-preview-caller': pageKey, 'registry-call-caller': Buffer.from(JSON.stringify({
        kind: 'service', via: 'machine', role: 'writer', clientId,
      })).toString('base64url'), ...(hold && { 'x-hold': '1' }) },
  })
  const held = call('worker-a', true)
  try {
    await entered.promise
    assert.equal((await call('worker-a', false, 'another-page-key')).status, 503)
    assert.equal((await call('worker-b')).status, 204)
  } finally {
    pending.resolve()
    assert.equal((await held).status, 204)
  }
})

test('the function host refuses an unrecognized caller kind', async t => {
  const host = await startFunctionHost(new Map([['renew', () => new Response(null, { status: 204 })]]), {
    authorize: () => 'unknown', coordinatorOnly: new Set(), machineFunctions: new Set(['renew']),
  })
  t.after(() => host.close())
  const response = await fetch(host.origin + '/functions/renew', {
    method: 'POST', headers: { authorization: 'Bearer synthetic-page' },
  })
  assert.equal(response.status, 401)
})

test('a Coordinator-only function refuses the page gateway, and Coordinator reaches only machine functions', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-coordinator-only-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Preview</p>')
  const key = 'synthetic-function-host-key-0123456789abcdefghij'
  const admitted = []
  const handle = request => {
    admitted.push([callerVia(request.headers.get('registry-call-caller')), request.headers.get('authorization')])
    return new Response(null, { status: 204 })
  }
  const host = await startFunctionHost(new Map([['publish', handle], ['draft', handle]]), {
    authorize: functionHostAuthorizer(key), coordinatorOnly: new Set(['publish']), machineFunctions: new Set(['publish']),
  })
  t.after(() => host.close())
  const gateway = await startPreviewGateway({
    origin: null, port: 0, productId: 'permits', profile: 'reader',
    breg: 'http://127.0.0.1:12345', application: host.origin, functionKey: key,
    authorization: () => 'Bearer synthetic-page', publicDirectory: root,
    preview: { page: '/', functions: ['draft'], coordinatorFunctions: ['publish'], breg: {} },
    person: pagePerson,
  })
  t.after(() => gateway.close())
  const page = {
    origin: gateway.origin, 'registry-client': 'page', 'x-registry-preview-caller-kind': 'coordinator',
    'x-registry-preview-function': 'forged', authorization: 'Bearer forged',
  }
  const post = (url, headers) => fetch(url, { method: 'POST', headers })
  const refused = await post(gateway.origin + '/api/functions/publish', page)
  assert.equal(refused.status, 404)
  assert.equal(refused.headers.get('registry-session-answer'), '1')
  assert.equal((await refused.json()).code, 'session.not-found')
  assert.equal((await post(gateway.origin + '/api/functions/draft', page)).status, 204)
  assert.equal((await post(host.origin + '/functions/publish', {
    authorization: 'Bearer synthetic-page', 'x-registry-preview-function': key,
    'x-registry-preview-caller-kind': 'coordinator',
  })).status, 404)
  assert.equal((await post(host.origin + '/functions/publish', {
    authorization: 'Bearer ' + key, 'x-registry-preview-caller-kind': 'page',
  })).status, 204)
  // A function that declares no machine caller is not Coordinator's to call.
  assert.equal((await post(host.origin + '/functions/draft', { authorization: 'Bearer ' + key })).status, 404)
  assert.deepEqual(admitted, [['page', null], ['coordinator', null]])
})

test('the manifest concurrency caps span callers and hold until the response body ends', { timeout: 5000 }, async t => {
  const streams = new Set()
  const cancelled = Promise.withResolvers()
  const module = {
    handle: () => {
      let body
      return new Response(new ReadableStream({
        start(controller) {
          body = controller
          streams.add(controller)
          controller.enqueue(new TextEncoder().encode('started'))
        },
        cancel() {
          streams.delete(body)
          cancelled.resolve()
        },
      }))
    },
    notStarted: () => Response.json({ code: 'function.not-started' }, { status: 503, headers: { 'retry-after': '1' } }),
  }
  const host = await startFunctionHost(new Map([['draft', module]]), {
    authorize: () => 'gateway', coordinatorOnly: new Set(), machineFunctions: new Set(),
    functionLimits: { draft: { timeoutSeconds: 10, bodyBytes: 4, concurrency: { perCaller: 1, total: 2 } } },
  })
  t.after(() => {
    for (const controller of streams) controller.close()
    return host.close()
  })
  const call = caller => fetch(host.origin + '/functions/draft', { headers: { 'x-registry-preview-caller': caller } })
  const refused = async caller => {
    const refusal = await call(caller)
    assert.deepEqual([refusal.status, refusal.headers.get('retry-after'), (await refusal.json()).code],
      [503, '1', 'function.not-started'])
  }
  const first = await call('one')
  assert.equal(first.status, 200)
  await refused('one')
  const second = await call('two')
  assert.equal(second.status, 200)
  await refused('three')
  const firstStream = streams.values().next().value
  streams.delete(firstStream)
  firstStream.close()
  assert.equal(await first.text(), 'started')
  const third = await call('three')
  assert.equal(third.status, 200)
  await second.body.cancel()
  await cancelled.promise
  assert.equal((await call('four')).status, 200)
  assert.equal((await call('five')).status, 503)
  const thirdStream = streams.values().next().value
  streams.delete(thirdStream)
  thirdStream.error(new Error('Synthetic answer stream error'))
  await assert.rejects(third.text())
  assert.equal((await call('three')).status, 200)
})

test('the function host requires explicit Coordinator-only and machine function sets', async () => {
  for (const [coordinatorOnly, machineFunctions, message] of [
    [undefined, new Set(), /requires a Coordinator-only function set/u],
    [[], new Set(), /requires a Coordinator-only function set/u],
    [new Set(), undefined, /requires the set of functions Coordinator may call/u],
    [new Set(), ['publish'], /requires the set of functions Coordinator may call/u],
  ]) {
    const start = startFunctionHost(new Map(), { authorize: () => false, coordinatorOnly, machineFunctions })
    await assert.rejects(start.then(host => host.close()), message)
  }
})

test('the plan readers allow a function no products and read no machine functions as none', () => {
  const plan = {
    product: { id: 'permits' }, routeProducts: [],
    preview: { page: '/', functions: ['draft', 'notify'], breg: {} },
    functionProducts: { draft: ['permits'], notify: [] },
  }
  assert.deepEqual(functionProducts(plan), { draft: ['permits'], notify: [] })
  assert.deepEqual(machineFunctions(plan), [])
  const none = { product: { id: 'permits' }, preview: { page: '/', functions: [], breg: {} } }
  assert.deepEqual([manifestFunctionLimits(none.preview, []), functionProducts(none), machineFunctions(none)], [{}, {}, []])
})

test('the function host binds its reserved port and admits only the run host key', async (t) => {
  const key = 'synthetic-function-host-key-0123456789abcdefghij'
  const authorize = functionHostAuthorizer(key)
  const call = headers => new Request('http://127.0.0.1/functions/renew', { method: 'POST', headers })
  // The gateway relays the page's principal with the host key header.
  assert.equal(authorize(call({ authorization: 'Bearer page.token', 'x-registry-preview-function': key })), 'gateway')
  // Coordinator presents the host key itself as its bearer credential.
  assert.equal(authorize(call({ authorization: 'Bearer ' + key })), 'coordinator')
  for (const headers of [
    { authorization: 'Bearer page.token' },
    { authorization: 'Bearer ' + key + 'x' },
    { authorization: 'Bearer page.token', 'x-registry-preview-function': 'wrong' },
    { authorization: 'Bearer ' + key, 'x-registry-preview-function': 'wrong' },
  ]) {
    assert.equal(authorize(call(headers)), false, JSON.stringify(headers))
  }
  assert.throws(() => functionHostAuthorizer('short'))

  const reservation = createServer()
  await new Promise(resolve => reservation.listen(0, '127.0.0.1', resolve))
  const { port } = reservation.address()
  await new Promise(resolve => reservation.close(resolve))
  let seen
  const host = await startFunctionHost(new Map([
    ['renew', async request => {
      seen = request.headers.get('authorization')
      return new Response('renewed')
    }],
  ]), { authorize, coordinatorOnly: new Set(), machineFunctions: new Set(['renew']), port })
  t.after(() => host.close())
  assert.equal(host.origin, 'http://127.0.0.1:' + port)
  const route = host.origin + '/functions/renew'
  assert.equal((await fetch(route, { method: 'POST', headers: { authorization: 'Bearer other.token' } })).status, 401)
  const answer = await fetch(route, { method: 'POST', headers: { authorization: 'Bearer ' + key } })
  assert.equal(await answer.text(), 'renewed')
  assert.equal(seen, null)
})

test('the run host key file must be owner-only, in the run directory, and well formed', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-key-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  await writeFile(deployment, 'service declaration')
  const declarationDigest = createHash('sha256').update('service declaration').digest('hex')
  const artifact = {
    declarationDigest,
    product: { id: 'licenses', member: 'licenses', audience: 'urn:preview', profile: 'holder' },
    preview: { page: '/', functions: ['renew'], breg: {} },
  }
  const authorizationFile = join(root, 'authorization')
  await writeFile(authorizationFile, 'Authorization: Bearer synthetic.actor.token\n', { mode: 0o600 })
  const keyFile = join(root, 'function-host-key')
  const key = 'synthetic-function-host-key-0123456789abcdefghij'
  const runFile = join(root, 'application-run.json')
  await writeFile(runFile, JSON.stringify({
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin: 'http://127.0.0.1:23456', port: 23456, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:preview' },
    preview: {
      productId: 'licenses', profile: 'holder', authorizationFile, declarationDigest,
      functionHost: { port: 45678, keyFile },
    },
  }))
  await writeFile(keyFile, key + '\n', { mode: 0o600 })
  await configure({ artifact, deployment, runFile })
  assert.equal(await readHostKey(keyFile), key)

  await chmod(keyFile, 0o640)
  await assert.rejects(configure({ artifact, deployment, runFile }), /owner-only/u)
  await chmod(keyFile, 0o600)
  await rm(keyFile)
  await writeFile(join(root, 'elsewhere'), key, { mode: 0o600 })
  await symlink(join(root, 'elsewhere'), keyFile)
  await assert.rejects(configure({ artifact, deployment, runFile }), /owner-only/u)
  await rm(keyFile)
  for (const malformed of ['short', key + ' extra', 'Bearer ' + key]) {
    await writeFile(keyFile, malformed, { mode: 0o600 })
    await assert.rejects(readHostKey(keyFile), /host key/u)
    await rm(keyFile)
  }
})

test('an actors policy compiles per-product routes and is exclusive with the single-actor form', () => {
  const actors = {
    applicant: { breg: { post: ['/v1/actions/submit-application'] }, coordinator: { get: ['/v1/runs/{runId}'], post: ['/v1/runs'] } },
    officer: { casework: { get: ['/v1/review-tasks'], post: ['/v1/review-tasks/{taskId}/decisions'] } },
  }
  const policy = previewPolicy({ page: '/', functions: ['assess-permit'], actors })
  assert.deepEqual([...policy.actors.keys()], ['applicant', 'officer'])
  const run = '00000000-0000-4000-8000-000000000001'
  assert.equal(policy.actors.get('applicant').coordinator('GET', '/v1/runs/' + run), true)
  assert.equal(policy.actors.get('applicant').coordinator('GET', '/v1/runs/not-a-uuid'), false)
  assert.equal(policy.actors.get('officer').casework('POST', '/v1/review-tasks/' + run + '/decisions'), true)
  assert.equal(policy.actors.get('officer').breg, undefined)
  assert.equal(policy.allowsBreg('GET', '/v1/records/licenses'), false)
  for (const invalid of [
    { page: '/', functions: [], actors, breg: {} },
    { page: '/', functions: [] },
    { page: '/', functions: [], actors: {} },
    { page: '/', functions: [], actors: { Applicant: {} } },
    { page: '/', functions: [], actors: { applicant: { messaging: {} } } },
    { page: '/', functions: [], actors: { applicant: { coordinator: { get: ['/v1/runs/{runId}/{taskId}'] } } } },
    { page: '/', functions: [], actors: { officer: { casework: { get: ['/v1/review-tasks/{record_id}/{taskId}'] } } } },
    { page: '/', functions: [], actors: { officer: { casework: { get: ['/v1/review-tasks/{taskId}/{revision}/{revision}'] } } } },
  ]) {
    assert.throws(() => previewPolicy(invalid), JSON.stringify(invalid))
  }
  assert.equal(compileRoutes({ get: ['/v1/review-tasks/{taskId}'] })('GET', '/v1/review-tasks/' + run), true)
  // {revision} matches one bounded revision number on any product's route.
  const revisions = compileRoutes({ get: ['/v1/runs/{runId}/revisions/{revision}'] })
  assert.equal(revisions('GET', '/v1/runs/' + run + '/revisions/7'), true)
  assert.equal(revisions('GET', '/v1/runs/' + run + '/revisions/0'), false)
  assert.equal(revisions('GET', '/v1/runs/' + run + '/revisions/9223372036854775808'), false)
})

test('a gateway relays each product with its own credential, profile and routes', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-products-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const seen = []
  const upstream = createServer((request, response) => {
    seen.push([request.headers.host.split(':')[1], request.url, request.headers.authorization])
    response.writeHead(200, { 'content-type': 'application/json' }).end('{}')
  })
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => upstream.close(resolve)))
  const other = createServer((request, response) => {
    seen.push(['other', request.url, request.headers.authorization])
    response.writeHead(403, { 'content-type': 'application/json' }).end('{"code":"profile.not-authorized"}')
  })
  await new Promise(resolve => other.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => other.close(resolve)))
  const origin = server => 'http://127.0.0.1:' + server.address().port
  const gateway = await startPreviewGateway({
    origin: null, port: 0, application: 'http://127.0.0.1:1', publicDirectory: root,
    preview: { page: '/', functions: ['assess-permit'], actors: { applicant: {} } },
    actor: 'applicant', person: { ...pagePerson, signInKind: 'applicant' },
    products: {
      'permit-flow': { origin: origin(upstream), profile: null, authorization: () => 'Bearer applicant.coordinator',
        allows: compileRoutes({ post: ['/v1/runs'] }) },
      'permit-review': { origin: origin(other), profile: 'permit-requester', authorization: () => 'Bearer applicant.casework',
        allows: compileRoutes({ post: ['/v1/review-tasks/{taskId}/decisions'] }) },
    },
  })
  t.after(() => gateway.close())
  const headers = { origin: gateway.origin, 'registry-client': 'page', 'content-type': 'application/json' }
  const post = path => fetch(gateway.origin + path, { method: 'POST', headers, body: '{}' })
  assert.equal((await post('/registry/permit-flow/v1/runs')).status, 200)
  assert.equal((await post('/registry/permit-flow/v1/runs?accessProfile=x')).status, 404)
  assert.equal((await post('/registry/permit-flow/v1/other')).status, 404)
  const task = '00000000-0000-4000-8000-000000000002'
  const refused = await post('/registry/permit-review/v1/review-tasks/' + task + '/decisions')
  // The owning product's own refusal reaches the page unchanged.
  assert.equal(refused.status, 403)
  assert.equal((await refused.json()).code, 'profile.not-authorized')
  assert.equal((await post('/registry/permit-review/v1/review-tasks/' + task + '/decisions?accessProfile=permit-officer')).status, 403)
  assert.equal((await post('/registry/unknown/v1/runs')).status, 404)
  // The page learns which actor this origin serves, and nothing else.
  const actor = await fetch(gateway.origin + '/_rstack/actor', { headers: { 'registry-client': 'page' } })
  assert.equal(actor.status, 200)
  assert.deepEqual(await actor.json(), { actor: 'applicant' })
  assert.equal((await fetch(gateway.origin + '/_rstack/actor')).status, 403)
  for (const foreign of [{ origin: 'http://127.0.0.1:1' }, { 'sec-fetch-site': 'cross-site' }]) {
    const answer = await fetch(gateway.origin + '/_rstack/actor', { headers: { 'registry-client': 'page', ...foreign } })
    assert.equal(answer.status, 403, JSON.stringify(foreign))
  }
  assert.deepEqual(seen.map(([, url, authorization]) => [url, authorization]), [
    ['/v1/runs', 'Bearer applicant.coordinator'],
    ['/v1/review-tasks/' + task + '/decisions?accessProfile=permit-requester', 'Bearer applicant.casework'],
  ])
})

test('prepare checks each actor origin, product, profile and credential against the plan', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-actors-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  await writeFile(deployment, 'service declaration')
  const declarationDigest = createHash('sha256').update('service declaration').digest('hex')
  const artifact = {
    declarationDigest,
    product: { id: 'permits', member: 'permits', audience: 'urn:permits', profile: 'permit-applicant' },
    routeProducts: [
      { id: 'casework', kind: 'casework', audience: 'urn:review' },
      { id: 'permit-flow', kind: 'coordinator', audience: 'urn:flow' },
    ],
    preview: { page: '/', functions: ['assess-permit'], actors: {
      applicant: { breg: { post: ['/v1/actions/submit-application'] }, coordinator: { post: ['/v1/runs'] } },
      officer: { casework: { get: ['/v1/review-tasks'] } },
    } },
  }
  const file = name => join(root, name)
  const run = {
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin: 'http://127.0.0.1:23456', port: 23456, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:permits' },
    preview: {
      productId: 'permits', profile: 'permit-applicant', declarationDigest,
      functionHost: { port: 45678, keyFile: file('key') },
      actors: [
        { name: 'applicant', origin: 'http://127.0.0.1:23456', port: 23456, products: {
          permits: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:permits', profile: 'permit-applicant', authorizationFile: file('a-breg') },
          'permit-flow': { baseUrl: 'http://127.0.0.1:34568', audience: 'urn:flow', profile: null, authorizationFile: file('a-flow') },
        } },
        { name: 'officer', origin: 'http://127.0.0.1:23457', port: 23457, products: {
          permits: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:permits', profile: 'permit-reader', authorizationFile: file('o-breg') },
          casework: { baseUrl: 'http://127.0.0.1:34569', audience: 'urn:review', profile: 'permit-officer', authorizationFile: file('o-casework') },
        } },
      ],
    },
  }
  const valid = await prepareRuntimeConfig({ artifact, deployment, run })
  assert.equal(valid.preview.actors.length, 2)
  const changed = change => {
    const copy = structuredClone(run)
    change(copy.preview.actors)
    return copy
  }
  for (const [invalid, message] of [
    [changed(actors => actors.reverse()), /actors differ from the checked plan/u],
    [changed(actors => { actors[0].port = 23458; actors[0].origin = 'http://127.0.0.1:23458' }), /first preview actor must serve the run origin/u],
    [changed(actors => { actors[1].port = 23456; actors[1].origin = 'http://127.0.0.1:23456' }), /own reserved loopback address/u],
    [changed(actors => { actors[1].port = 45678; actors[1].origin = 'http://127.0.0.1:45678' }), /own reserved loopback address/u],
    [changed(actors => { delete actors[1].products.casework }), /reaches a product it has no credential for/u],
    [changed(actors => { actors[0].products['permit-flow'].profile = 'permit-starter' }), /actor product differs from the checked plan/u],
    [changed(actors => { actors[1].products.casework.profile = null }), /actor product differs from the checked plan/u],
    [changed(actors => { actors[1].products.casework.audience = 'urn:other' }), /actor product differs from the checked plan/u],
    [changed(actors => { actors[1].products.casework.authorizationFile = 'relative' }), /actor product differs from the checked plan/u],
    [changed(actors => { actors[1].products.casework.baseUrl = 'http://127.0.0.1:23457' }), /product on the actor's own origin/u],
    [changed(actors => { actors[1].products.unknown = actors[1].products.casework }), /product the plan does not route/u],
    [{ ...run, preview: { ...run.preview, authorizationFile: file('single') } }, /takes no single authorization file/u],
  ]) {
    await assert.rejects(prepareRuntimeConfig({ artifact, deployment, run: invalid }), message)
  }
  // The single-actor form takes no actors list.
  const single = { ...artifact, preview: { page: '/', functions: [], breg: {} } }
  await assert.rejects(prepareRuntimeConfig({ artifact: single, deployment, run }), /single-actor preview takes no actors/u)
})

test('configure refuses an actor credential file that is not owner-only or is a link', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-actor-files-'))
  t.after(() => rm(root, { recursive: true }))
  const deployment = join(root, 'service.yaml')
  await writeFile(deployment, 'service declaration')
  const declarationDigest = createHash('sha256').update('service declaration').digest('hex')
  const artifact = {
    declarationDigest,
    product: { id: 'permits', member: 'permits', audience: 'urn:permits', profile: 'permit-applicant' },
    routeProducts: [],
    preview: { page: '/', functions: [], actors: { applicant: { breg: { get: ['/v1/records/permits'] } } } },
  }
  const file = name => join(root, name)
  const runFile = file('application-run.json')
  await writeFile(runFile, JSON.stringify({
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run', origin: 'http://127.0.0.1:23456', port: 23456, insecureLocal: true,
    breg: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:permits' },
    preview: {
      productId: 'permits', profile: 'permit-applicant', declarationDigest,
      actors: [{ name: 'applicant', origin: 'http://127.0.0.1:23456', port: 23456, products: {
        permits: { baseUrl: 'http://127.0.0.1:34567', audience: 'urn:permits', profile: 'permit-applicant', authorizationFile: file('a-breg') },
      } }],
    },
  }))
  await writeFile(file('a-breg'), 'Authorization: Bearer applicant.permits\n', { mode: 0o600 })
  await configure({ artifact, deployment, runFile })
  await chmod(file('a-breg'), 0o640)
  await assert.rejects(configure({ artifact, deployment, runFile }), /owner-only/u)
  await rm(file('a-breg'))
  await writeFile(file('elsewhere'), 'Authorization: Bearer applicant.permits\n', { mode: 0o600 })
  await symlink(file('elsewhere'), file('a-breg'))
  await assert.rejects(configure({ artifact, deployment, runFile }), /owner-only/u)
})

test('each actor gateway carries only its own credentials and routes', async t => {
  const root = await mkdtemp(join(tmpdir(), 'registry-preview-isolation-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Page</p>')
  const seen = []
  const upstream = createServer((request, response) => {
    seen.push([request.url, request.headers.authorization, callerVia(request.headers['registry-call-caller'])])
    response.writeHead(200, { 'content-type': 'application/json' }).end('{}')
  })
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => upstream.close(resolve)))
  const base = 'http://127.0.0.1:' + upstream.address().port
  const artifact = {
    product: { id: 'permits', audience: 'urn:permits', profile: 'permit-applicant' },
    routeProducts: [
      { id: 'casework', kind: 'casework', audience: 'urn:review' },
      { id: 'permit-flow', kind: 'coordinator', audience: 'urn:flow' },
    ],
    preview: { page: '/', functions: ['assess-permit'], actors: {
      applicant: { breg: { post: ['/v1/actions/submit-application'] }, coordinator: { post: ['/v1/runs'] } },
      officer: { casework: { get: ['/v1/review-tasks'] } },
    } },
  }
  const credential = async (name, id) => {
    const path = join(root, name + '-' + id)
    await writeFile(path, 'Authorization: Bearer ' + name + '.' + id + '\n', { mode: 0o600 })
    return path
  }
  const product = async (name, id, profile) => ({ baseUrl: base, audience: 'urn:' + id, profile, authorizationFile: await credential(name, id) })
  const actors = [
    { name: 'applicant', origin: null, port: 0, products: {
      permits: await product('applicant', 'permits', 'permit-applicant'),
      'permit-flow': await product('applicant', 'permit-flow', null),
    } },
    { name: 'officer', origin: null, port: 0, products: {
      permits: await product('officer', 'permits', 'permit-reader'),
      casework: await product('officer', 'casework', 'permit-officer'),
    } },
  ]
  const options = actorGatewayOptions(artifact, actors)
  assert.deepEqual(options.map(option => option.actor), ['applicant', 'officer'])
  const gateways = {}
  for (const option of options) {
    gateways[option.actor] = await startPreviewGateway({
      ...option, application: base, publicDirectory: root, preview: artifact.preview, functionKey: 'k'.repeat(32),
      person: { ...pagePerson, signInKind: option.actor },
    })
    t.after(() => gateways[option.actor].close())
  }
  const call = async (name, method, path) => {
    const gateway = gateways[name]
    const response = await fetch(gateway.origin + path, {
      method, headers: { origin: gateway.origin, 'registry-client': 'page', 'content-type': 'application/json' },
      body: method === 'POST' ? '{}' : undefined,
    })
    return response.status
  }
  assert.equal(await call('applicant', 'POST', '/registry/permits/v1/actions/submit-application'), 200)
  assert.equal(await call('applicant', 'POST', '/registry/permit-flow/v1/runs'), 200)
  assert.equal(await call('applicant', 'GET', '/registry/casework/v1/review-tasks'), 404)
  assert.equal(await call('applicant', 'POST', '/api/functions/assess-permit'), 200)
  assert.equal(await call('officer', 'GET', '/registry/casework/v1/review-tasks'), 200)
  assert.equal(await call('officer', 'POST', '/registry/permit-flow/v1/runs'), 404)
  assert.equal(await call('officer', 'POST', '/registry/permits/v1/actions/submit-application'), 404)
  assert.equal(await call('officer', 'POST', '/api/functions/assess-permit'), 200)
  // A function call carries a pass, not either actor's credential.
  assert.deepEqual(seen, [
    ['/v1/actions/submit-application?accessProfile=permit-applicant', 'Bearer applicant.permits', undefined],
    ['/v1/runs', 'Bearer applicant.permit-flow', undefined],
    ['/functions/assess-permit', undefined, 'page'],
    ['/v1/review-tasks?accessProfile=permit-officer', 'Bearer officer.casework', undefined],
    ['/functions/assess-permit', undefined, 'page'],
  ])
})

test('an actors preview supplies only the checked Proposal authors', () => {
  const product = { id: 'permits', member: 'permits', project: '/project', profile: 'permit-applicant' }
  const functionProducts = { 'assess-permit': [] }
  const single = generatorArguments({ product, preview: { functions: ['assess-permit'] }, functionProducts }, '/staged')
  assert.deepEqual(single.slice(single.indexOf('--author-profile'), single.indexOf('--author-profile') + 2),
    ['--author-profile', 'permits=permit-applicant'])
  const actors = generatorArguments({
    product, preview: { functions: ['assess-permit'], actors: { applicant: {} } }, functionProducts,
  }, '/staged')
  assert.equal(actors.includes('--author-profile'), false)
  const reviewed = generatorArguments({
    product, preview: { actors: {}, functions: [] }, proposalAuthorProfiles: ['author', 'other-author'],
  }, '/staged')
  assert.deepEqual(reviewed.flatMap((arg, index) => arg === '--author-profile' ? [reviewed[index + 1]] : []),
    [product.member + '=author', product.member + '=other-author'])
  assert.match(generationError('The authorProfile "x" cannot start Proposals in permits.').message,
    /Select a preview actor whose BReg profile can start Proposals/u)
  assert.equal(generationError('generator diagnostic').message, 'generator diagnostic')
  assert.match(generationError('').message, /Preview client generation failed/u)
})

test('a public preview function generates only its service product binding', () => {
  const plan = {
    product: { id: 'permits', member: 'permits', project: '/project', profile: null },
    preview: { functions: ['search', 'staff'], publicFunctions: ['search'] },
    functionProducts: { search: [], staff: [] },
    functionServiceProducts: { search: { role: 'public-search', products: ['permits'] } },
  }
  const args = generatorArguments(plan, '/staged')
  const values = flag => args.flatMap((arg, index) => arg === flag ? [args[index + 1]] : [])
  assert.deepEqual(values('--preview-function'), ['staff'])
  assert.deepEqual(values('--preview-public-function'), ['search'])
  assert.deepEqual(values('--preview-service-function'), ['search=permits:breg'])
})

test('an actors preview builds when only a service function can file a Proposal', async t => {
  const breg = { get: ['/v1/proposals/{recordId}'] }
  const build = await buildFunctionFixture(t, {
    'file-correction': [
      'import { defineFunction } from "../../generated/server.js"',
      'export default defineFunction("file-correction", async (_request, ctx) => {',
      '  const { data } = await ctx.asService.licences.call("actions.correct-address.start", {',
      '    body: { input: { facilityId: "facility-1", city: "Example City" } }, idempotencyKey: "fixture-correction",',
      '  })',
      '  return Response.json(data)',
      '})',
    ].join('\n'),
  }, undefined, {
    actors: { holder: { breg } },
    serviceProducts: { 'file-correction': { role: 'intake', products: ['licence-registry'] } },
    openapi: new URL('../../../../products/breg/generated/facility/generated/openapi.json', import.meta.url).pathname,
    page: [
      'import { createRegistryClient } from "../../generated/service.js"',
      'const proposals = createRegistryClient().licences.proposalsAs("facility-correction-applier")',
      '// @ts-expect-error The checked plan gives no browser actor a start helper.',
      'void proposals.start',
    ].join('\n'),
  })
  const seen = []
  const upstream = createServer((request, response) => {
    seen.push([request.method, request.url])
    response.writeHead(200, { 'content-type': 'application/json' }).end('{}')
  })
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => upstream.close(resolve)))
  const base = 'http://127.0.0.1:' + upstream.address().port
  for (const [name, authorPlan, refusal] of [
    ['omitted', {}],
    ['empty', { proposalAuthorProfiles: [] }],
    ['malformed', { proposalAuthorProfiles: [null] }, /cannot start Proposals/u],
    ['non-browser actor name', { proposalAuthorProfiles: ['intake'] }, /cannot start Proposals/u],
  ]) {
    await t.test(name, async subtest => {
      if (refusal) {
        await assert.rejects(build(name, authorPlan), refusal)
        return
      }
      const artifact = await build(name, authorPlan)
      const manifest = JSON.parse(await readFile(join(artifact, 'manifest.json'), 'utf8'))
      assert.deepEqual(manifest.preview.actors.holder.breg, breg)
      assert.deepEqual(manifest.functionServiceProducts, {
        'file-correction': { role: 'intake', products: ['licence-registry'] },
      })
      const gateway = await startPreviewGateway({
        origin: null, port: 0, application: base, publicDirectory: join(artifact, manifest.staticOutput),
        preview: manifest.preview, actor: 'holder', person: pagePerson,
        products: {
          'licence-registry': { origin: base, profile: 'facility-correction-applier', authorization: () => 'Bearer fixture',
            allows: compileRoutes(manifest.preview.actors.holder.breg) },
        },
      })
      subtest.after(() => gateway.close())
      const headers = { origin: gateway.origin, 'registry-client': 'page', 'content-type': 'application/json' }
      const prefix = gateway.origin + '/registry/licence-registry'
      const proposal = prefix + '/v1/proposals/00000000-0000-4000-8000-000000000001'
      assert.equal((await fetch(proposal + '?accessProfile=facility-correction-applier', { headers })).status, 200)
      assert.equal((await fetch(proposal + '?accessProfile=facility-correction-author', { headers })).status, 403)
      assert.equal((await fetch(prefix + '/v1/actions/correct-address/proposals', {
        headers, method: 'POST', body: '{}',
      })).status, 404)
    })
  }
  assert.deepEqual(seen, Array.from({ length: 2 }, () => [
    'GET', '/v1/proposals/00000000-0000-4000-8000-000000000001?accessProfile=facility-correction-applier',
  ]))
})

async function buildFunctionFixture(t, sources, shared, { actors, serviceProducts, openapi, page = 'document.title = "Preview"' } = {}) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-preview-functions-')))
  t.after(() => rm(root, { recursive: true }))
  const file = join(root, 'service.yaml')
  const ui = join(root, 'web')
  const manifest = 'fixture declaration'
  await writeFile(file, manifest)
  await mkdir(join(ui, 'src'), { recursive: true })
  await mkdir(join(ui, 'public'))
  await writeFile(join(ui, 'src', 'page.ts'), page)
  await writeFile(join(ui, 'public', 'index.html'), '<script src="/app.js"></script>')
  const compiler = join(root, 'bregctl')
  await writeFile(compiler, [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    'if [[ "$1" == --version ]]; then printf "bregctl %s\\n" "$BREG_TEST_VERSION"; exit; fi',
    '[[ "$1" == generate && "$2" == openapi && -d "$3" && "$4" == --output ]]',
    'mkdir -p "$5/generated"',
    'cp "$BREG_TEST_OPENAPI" "$5/generated/openapi.json"',
  ].join('\n'), { mode: 0o700 })
  const version = JSON.parse(await readFile(new URL('../../package.json', import.meta.url), 'utf8')).version
  const functions = {}
  for (const [name, source] of Object.entries(sources)) {
    const path = join(root, 'functions', name, 'index.ts')
    await mkdir(join(root, 'functions', name), { recursive: true })
    await writeFile(path, source)
    functions[name] = path
  }
  if (shared !== undefined) await writeFile(join(root, 'functions', 'http-client.ts'), shared)
  const names = Object.keys(functions)
  const plan = {
    file, workspaceRoot: root, declarationDigest: createHash('sha256').update(manifest).digest('hex'),
    product: { id: 'licence-registry', member: 'licences', project: root, profile: 'licence-holder', audience: 'urn:preview' },
    ui: { project: ui, output: join(ui, 'dist') }, functions,
    preview: { page: '/', functions: names, ...(actors ? { actors } : { actor: 'holder', breg: {} }) },
    functionProducts: Object.fromEntries(names.map(name => [name, serviceProducts?.[name] ? [] : ['licence-registry']])),
    functionServiceProducts: serviceProducts,
    machineFunctions: [], serviceId: 'licensing', manifestFunctions: names.map(manifestItem),
  }
  const env = { RSTACK_BREGCTL_BIN: compiler, BREG_TEST_VERSION: version,
    BREG_TEST_OPENAPI: openapi ?? new URL('../../tests/fixtures/breg-list.openapi.json', import.meta.url).pathname }
  return async (name, overrides = {}) => {
    const previous = Object.fromEntries(Object.keys(env).map(key => [key, process.env[key]]))
    Object.assign(process.env, env)
    const artifact = join(root, name)
    try {
      await buildPreview({ ...plan, ...overrides }, artifact)
      return artifact
    } finally {
      for (const [key, value] of Object.entries(previous)) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
    }
  }
}

test('bundles track an imported fetch alias with one set of listeners', async t => {
  const entry = (name, method) => [
    'import { send } from "../http-client.js"',
    'import { defineFunction } from "@registrystack/client/functions"',
    'export default defineFunction(' + JSON.stringify(name) + ', async request => {',
    '  await send(request.headers.get("x-fixture-outbound")!, { method: ' + JSON.stringify(method) + ' })',
    '  return new Response(null, { status: 429 })',
    '})',
  ].join('\n')
  const build = await buildFunctionFixture(t, { draft: entry('draft', 'POST'), publish: entry('publish', 'GET') },
    'export const send = fetch')
  const artifact = await build('artifact')
  const script = String.raw`
    import assert from 'node:assert/strict'
    import { pathToFileURL } from 'node:url'
    import { once } from 'node:events'
    import { createServer } from 'node:http'
    const original = globalThis.fetch
    const seen = []
    const peer = createServer((incoming, response) => {
      if (incoming.url !== '/registry-call-pass') seen.push(incoming.method)
      response.writeHead(204).end()
    })
    peer.listen(0, '127.0.0.1')
    await once(peer, 'listening')
    const target = '127.0.0.1:' + peer.address().port
    const diagnostics = process.getBuiltinModule('node:diagnostics_channel')
    const subscribe = diagnostics.subscribe
    const listeners = []
    diagnostics.subscribe = (name, listener) => {
      listeners.push(name)
      return subscribe(name, listener)
    }
    const root = pathToFileURL(process.argv[1] + '/')
    const { default: write } = await import(new URL('functions/draft.mjs', root))
    const wrapped = globalThis.fetch
    assert.notEqual(wrapped, original)
    const { default: read } = await import(new URL('functions/publish.mjs', root))
    assert.equal(globalThis.fetch, wrapped)
    const caller = { kind: 'person', via: 'page', person: {
      subject: 'fixture-subject', issuer: 'https://issuer.example', signInKind: 'holder', claims: {},
    } }
    const call = handler => handler.handle(new Request('http://127.0.0.1/api/functions/' + handler.name, {
      headers: {
        'registry-call-id': 'a'.repeat(32), 'registry-call-timeout': '1000',
        'registry-call-caller': Buffer.from(JSON.stringify(caller)).toString('base64url'),
        'registry-call-pass': 'rsp1_abcdefgh_' + 'A'.repeat(43),
        'x-fixture-outbound': 'http://' + target,
      },
    }), { productsUrl: target, secrets: {}, bundleDigest: 'b'.repeat(64),
      declarationDigest: 'd'.repeat(64), serviceId: 'licensing',
      limits: { timeoutSeconds: 1, bodyBytes: 1024 }, log() {} })
    for (let i = 0; i < 25; i++) {
      const [wrote, readOnly] = await Promise.all([call(write), call(read)])
      assert.equal(wrote.status, 503)
      assert.equal((await wrote.json()).outcomeUnknown, true)
      assert.equal(readOnly.status, 429)
    }
    assert.deepEqual(listeners, ['undici:request:create', 'undici:request:headers', 'undici:request:trailers', 'undici:request:error',
      'http.client.request.created', 'http.client.response.finish'])
    assert.equal(seen.filter(method => method === 'POST').length, 25)
    assert.equal(seen.filter(method => method === 'GET').length, 25)
    await new Promise(resolve => peer.close(resolve))
  `
  const child = spawn(process.execPath, ['--input-type=module', '-e', script, artifact], { stdio: ['ignore', 'ignore', 'pipe'] })
  let stderr = ''
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk })
  assert.equal((await once(child, 'close'))[0], 0, stderr)
})

test('the preview build refuses a function entry that hides another declared name', async t => {
  const source = 'import { defineFunction } from "@registrystack/client/functions"\n'
  const build = await buildFunctionFixture(t, {
    draft: source + 'const other = defineFunction("publish", () => new Response(null)); export default other',
    publish: source + 'export default defineFunction("publish", () => new Response(null))',
  })
  await assert.rejects(build('artifact'), /functions\/draft\/index\.ts must export default defineFunction\("draft", handler\)/u)
})
