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
  assert.deepEqual(manifest.files, ['dist', 'registry-generate.js', 'preview/*.mjs', 'LICENSE'])
})

test('the built holder binding is the one the package exports', async () => {
  const built = new URL('../dist/holder-function.js', import.meta.url)
  const { createHolderActionHandler } = await import(built.href) as typeof import('../holder-function.ts')
  assert.equal(typeof createHolderActionHandler, 'function')
})
