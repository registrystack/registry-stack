import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { declaredFunctionRoutes, functionRouteDifferences } from './routes.mjs'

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
  const { parse } = await import(pathToFileURL(module))
  const read = async url => parse(await readFile(url, 'utf8'))
  const session = await read(new URL('../session.yaml', import.meta.url))
  const service = await read(new URL(
    '../../../../products/platform/examples/service-previews/business-registration/service.yaml',
    import.meta.url,
  ))
  assert.deepEqual(functionRouteDifferences(session, service), [])
  assert.equal(session.gateway.functionHost.address, 'unix:/run/registry/functions/host.sock')
  const declarationBytes = await readFile(new URL(
    '../../../../products/platform/examples/service-previews/business-registration/service.yaml', import.meta.url,
  ))
  assert.equal(session.functions.declarationDigest, 'sha256:' + createHash('sha256').update(declarationBytes).digest('hex'))
})

test('the reference readiness probe uses the public function path', async () => {
  const runner = await readFile(new URL('./run-reference.sh', import.meta.url), 'utf8')
  assert.match(runner, /socketPath: '\/run\/registry\/functions\/host\.sock', path: '\/api\/functions\/register-business'/u)
})
