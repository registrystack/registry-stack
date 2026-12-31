import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

test('the browser package is publishable at the unified client release version', () => {
  const read = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'))
  const manifest = read('../package.json')
  const native = read('../../../crates/registry-stack-client-node/package.json')
  const lock = read('../package-lock.json')
  assert.ok(!manifest.private)
  assert.equal(manifest.version, native.version)
  assert.equal(lock.packages[''].version, manifest.version)
  assert.equal(lock.packages[''].name, manifest.name)
  assert.equal(manifest.exports['.'].types, './dist/browser.d.ts')
  assert.equal(manifest.exports['.'].default, './dist/browser.js')
  assert.deepEqual(manifest.exports['./mcp'], { types: './dist/mcp.d.ts', default: './dist/mcp.js' })
  // A trusted host invokes a holder-authorized Action through this binding.
  assert.deepEqual(manifest.exports['./holder-function'],
    { types: './dist/holder-function.d.ts', default: './dist/holder-function.js' })
  assert.equal(manifest.license, 'Apache-2.0')
  const binaries = { 'registry-generate': './registry-generate.js', 'registry-preview': './preview/cli.mjs' }
  assert.deepEqual(manifest.bin, binaries)
  assert.deepEqual(lock.packages[''].bin, Object.fromEntries(
    Object.entries(binaries).map(([name, path]) => [name, path.slice(2)]),
  ))
  const dependencies = { esbuild: '0.25.12', srvx: '1.0.8', typescript: '5.9.3', yaml: '2.9.1' }
  assert.deepEqual(manifest.dependencies, dependencies)
  assert.deepEqual(lock.packages[''].dependencies, dependencies)
  for (const [name, version] of Object.entries(dependencies)) {
    assert.equal(lock.packages['node_modules/' + name]?.version, version)
  }
  assert.deepEqual(manifest.files, [
    'dist', 'registry-generate.js', 'preview/*.mjs', 'preview/static-types.json', 'LICENSE',
  ])
})

test('the package builds and exports the holder binding source', async () => {
  // CI runs the tests before the build, so check the source the export is built from.
  const build = JSON.parse(readFileSync(new URL('../tsconfig.browser.json', import.meta.url), 'utf8'))
  assert.ok(build.include.includes('holder-function.ts'))
  const { createHolderActionHandler } = await import('../holder-function.ts')
  assert.equal(typeof createHolderActionHandler, 'function')
})

test('Function authoring exports the worker separately from Node generation', () => {
  const read = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'))
  const manifest = read('../package.json')
  for (const entry of ['function-authoring', 'generate-function-declarations']) {
    assert.deepEqual(manifest.exports['./' + entry], {
      types: './dist/' + entry + '.d.ts', default: './dist/' + entry + '.js',
    })
  }
  const build = read('../tsconfig.generator.json')
  assert.ok(build.include.includes('function-provider.ts'))
  assert.ok(build.compilerOptions.declaration)
})
