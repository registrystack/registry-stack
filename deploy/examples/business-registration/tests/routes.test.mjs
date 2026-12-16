import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { applyClaimSession, registrarDocument } from './claim-config.mjs'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { declaredFunctionRoutes, functionRouteDifferences, staffTokensToFunctionHost } from './routes.mjs'

const declaration = { functions: { 'register-business': { callers: { page: { roles: ['registrar'] } } } } }
const prefix = '/api/functions/register-business'
const entry = { prefix, callers: { page: { signIns: ['registrar'] } } }
const withEntry = (value) => ({ functions: { entries: { 'register-business': value } } })

test('each declared function becomes one exact function route', () => {
  assert.deepEqual(declaredFunctionRoutes(declaration), [prefix])
})

test('the narrowed reference matches its declaration', () => {
  assert.deepEqual(functionRouteDifferences(withEntry(entry), declaration), [])
})

test('a whole functions prefix is a difference', () => {
  assert.deepEqual(functionRouteDifferences(withEntry({ ...entry, prefix: '/api/functions/' }), declaration), [
    'forwarded but not declared: /api/functions/',
    'declared but not forwarded: ' + prefix,
  ])
})

test('an undeclared or missing function route is a difference', () => {
  const other = withEntry({ ...entry, prefix: '/api/functions/close-business' })
  assert.equal(functionRouteDifferences(other, declaration).length, 2)
  assert.deepEqual(functionRouteDifferences({}, declaration), ['declared but not forwarded: ' + prefix])
})

test('an ordinary module cannot stand in for a function route', () => {
  const modules = [{ id: 'functions', prefix, upstream: { cluster: 'functions' } }]
  assert.deepEqual(functionRouteDifferences({ modules }, declaration), [
    'function routed as a module: ' + prefix,
    'declared but not forwarded: ' + prefix,
  ])
})

test('a function without callers is a page function', () => {
  assert.deepEqual(declaredFunctionRoutes({ functions: { 'register-business': { products: ['businesses'] } } }), [
    prefix,
  ])
})

test('a function no page calls gets no browser route', () => {
  const machine = { callers: { machine: { roles: ['coordinator-service'] } } }
  assert.deepEqual(
    declaredFunctionRoutes({ functions: { ...declaration.functions, 'digest-application': machine } }),
    declaredFunctionRoutes(declaration),
  )
})

test('the declaration must name its functions', () => {
  const machineOnly = { functions: { digest: { callers: { machine: { roles: ['coordinator-service'] } } } } }
  for (const broken of [{}, { functions: {} }, { functions: ['register-business'] }, { functions: { 'Bad Name': {} } }, machineOnly]) {
    assert.throws(() => declaredFunctionRoutes(broken), /function/)
  }
  assert.deepEqual(
    declaredFunctionRoutes({ functions: { 'register-business': {}, 'close-business': {} } }),
    [prefix, '/api/functions/close-business'],
  )
})

test('the reference session forwards exactly the preview declaration', async t => {
  const module = process.env.REFERENCE_YAML_MODULE
  if (!module) {
    t.skip('Set REFERENCE_YAML_MODULE to a yaml package entry to check the shipped files.')
    return
  }
  const { parse, parseDocument } = await import(pathToFileURL(module))
  const read = async url => parse(await readFile(url, 'utf8'))
  const session = await read(new URL('../session.yaml', import.meta.url))
  assert.ok(session.callContext?.signingKeyRef === 'secret:file/call-context.jwk')
  const bytes = await readFile(new URL(
    '../../../../products/platform/examples/service-previews/business-registration/service.yaml',
    import.meta.url,
  ), 'utf8')
  const claimSession = structuredClone(session)
  applyClaimSession(claimSession)
  assert.deepEqual(functionRouteDifferences(claimSession, parse(bytes)), [])
  assert.equal(session.gateway.functionHost.address, 'unix:/run/registry/functions/host.sock')
  const registrar = registrarDocument(parseDocument(bytes)).toString({ flowCollectionPadding: false })
  assert.deepEqual(functionRouteDifferences(session, parse(registrar)), [])
  assert.equal(session.functions.declarationDigest, 'sha256:' + createHash('sha256').update(registrar).digest('hex'))
})

test('the reference readiness probe uses the public function path', async () => {
  const runner = await readFile(new URL('./run-reference.sh', import.meta.url), 'utf8')
  assert.match(runner, /socketPath: '\/run\/registry\/functions\/host\.sock', path: '\/api\/functions\/register-business'/u)
})

// A module on the function host sends it the person's product token, so its sign-ins stay
// apart from the ones staff and reviewers use.
const separated = {
  modules: [
    { id: 'functions', product: 'breg', signIns: ['registrar'], upstream: { cluster: 'registry-session-functions' } },
    { id: 'tasks', product: 'casework', signIns: ['reviewer'], upstream: { cluster: 'tasks' } },
  ],
  pages: [
    { prefix: '/apply/', signIn: 'registrar', upstream: { cluster: 'pages' } },
    { prefix: '/review/', signIn: 'reviewer', upstream: { cluster: 'review-pages' } },
  ],
  signIns: {
    registrar: { clientId: 'business-registrar', scopes: ['registry:business:register'] },
    reviewer: { clientId: 'casework-reviewer', scopes: ['casework:staff'] },
  },
}

test('no module that sends a product token to the function host admits a staff sign-in', () => {
  const reaches = name => [name + ' sends a product token to the function host and reaches staff work']
  assert.deepEqual(staffTokensToFunctionHost(separated), [])
  const changed = change => {
    const session = structuredClone(separated)
    change(session)
    return staffTokensToFunctionHost(session)
  }
  assert.deepEqual(changed(session => session.modules[1].signIns.push('registrar')), reaches('registrar'))
  assert.deepEqual(changed(session => session.modules[0].signIns.push('reviewer')), reaches('reviewer'))
  assert.deepEqual(changed(session => { session.pages[1].signIn = 'registrar' }), reaches('registrar'))
  // Any page but the applicant's is a staff page, including one this list does not know.
  assert.deepEqual(changed(session => session.pages.push({ prefix: '/admin/', signIn: 'registrar' })),
    reaches('registrar'))
  // A module on the function cluster counts, whatever product it names.
  assert.deepEqual(changed(session => session.modules.push(
    { id: 'more', product: 'other', signIns: ['reviewer'], upstream: { cluster: 'registry-session-functions' } })),
  reaches('reviewer'))
  // So does a module on a page cluster: the function host's namespace serves the pages.
  assert.deepEqual(changed(session => session.modules.push(
    { id: 'more', product: 'breg', signIns: ['reviewer'], upstream: { cluster: 'review-pages' } })),
  reaches('reviewer'))
  // A function route that carries no product token is not a module, so it passes.
  assert.deepEqual(changed(session => {
    session.functions = { entries: { review: {
      prefix: '/api/functions/review', callers: { page: { signIns: ['reviewer'] } },
    } } }
  }), [])
  assert.deepEqual(changed(session => { session.signIns.reviewer.clientId = 'business-registrar' }),
    ['registrar shares client business-registrar with reviewer'])
  assert.deepEqual(changed(session => session.signIns.registrar.scopes.push('casework:staff')),
    ['registrar shares scope casework:staff with reviewer'])
})
