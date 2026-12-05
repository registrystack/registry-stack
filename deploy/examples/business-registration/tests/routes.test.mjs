import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { declaredFunctionRoutes, functionRouteDifferences } from './routes.mjs'

const declaration = { functions: { 'register-business': { callers: { page: { roles: ['registrar'] } } } } }
const narrowed = {
  modules: [
    {
      id: 'businesses', product: 'breg', prefix: '/registry/businesses/',
      upstream: { cluster: 'registry', prefixRewrite: '/' },
    },
    {
      id: 'functions', product: 'breg', prefix: '/api/functions/register-business',
      upstream: { cluster: 'functions', prefixRewrite: '/functions/register-business' },
    },
  ],
}
const withModule = (change) => ({
  modules: narrowed.modules.map(module => module.id === 'functions' ? change(structuredClone(module)) : module),
})

test('each declared function becomes one exact function route', () => {
  assert.deepEqual(declaredFunctionRoutes(declaration), [
    { prefix: '/api/functions/register-business', rewrite: '/functions/register-business' },
  ])
})

test('the narrowed reference matches its declaration', () => {
  assert.deepEqual(functionRouteDifferences(narrowed, declaration), [])
})

test('a whole functions prefix is a difference', () => {
  const wide = withModule(module => ({
    ...module, prefix: '/api/functions/', upstream: { ...module.upstream, prefixRewrite: '/functions/' },
  }))
  assert.deepEqual(functionRouteDifferences(wide, declaration), [
    'forwarded but not declared: /api/functions/ -> /functions/',
    'declared but not forwarded: /api/functions/register-business -> /functions/register-business',
  ])
})

test('an undeclared or missing function route is a difference', () => {
  const other = withModule(module => ({
    ...module, prefix: '/api/functions/close-business',
    upstream: { ...module.upstream, prefixRewrite: '/functions/close-business' },
  }))
  assert.equal(functionRouteDifferences(other, declaration).length, 2)
  const none = { modules: narrowed.modules.filter(module => module.id !== 'functions') }
  assert.deepEqual(functionRouteDifferences(none, declaration), [
    'declared but not forwarded: /api/functions/register-business -> /functions/register-business',
  ])
})

test('a rewrite to another function is a difference', () => {
  const crossed = withModule(module => ({
    ...module, upstream: { ...module.upstream, prefixRewrite: '/functions/close-business' },
  }))
  assert.equal(functionRouteDifferences(crossed, declaration).length, 2)
})

test('a function without callers is a page function', () => {
  assert.deepEqual(declaredFunctionRoutes({ functions: { 'register-business': { products: ['businesses'] } } }), [
    { prefix: '/api/functions/register-business', rewrite: '/functions/register-business' },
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
  // Checked routes need one exclusive cluster each, so a second function needs
  // its own cluster before the reference can forward it.
  assert.throws(
    () => declaredFunctionRoutes({ functions: { 'register-business': {}, 'close-business': {} } }),
    /one exclusive cluster/,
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
})
