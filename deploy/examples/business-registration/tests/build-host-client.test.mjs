import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { buildHostClient, checkHostClient } from './build-host-client.mjs'

// REFERENCE_ESBUILD_PACKAGE names an installed esbuild package directory, such as the client's.
const esbuildPackage = process.env.REFERENCE_ESBUILD_PACKAGE
if (!esbuildPackage) throw new Error('Set REFERENCE_ESBUILD_PACKAGE to an installed esbuild package directory.')

// A preview with a stand-in client: its generator writes a server client that records the
// project's registry.yaml, so a changed project changes the output.
async function preview(t) {
  const root = await mkdtemp(join(tmpdir(), 'reference-host-client-test-'))
  t.after(() => rm(root, { recursive: true }))
  const client = join(root, 'node_modules/@registrystack/client')
  await mkdir(join(client, 'dist'), { recursive: true })
  await mkdir(join(root, 'project'))
  await writeFile(join(root, 'project/registry.yaml'), 'id: business-registration\n')
  await writeFile(join(client, 'package.json'), JSON.stringify({
    name: '@registrystack/client', version: '0.52.0-test', type: 'module',
    exports: { './holder-function': './dist/holder-function.js' },
  }))
  await writeFile(join(client, 'dist/holder-function.js'), 'export const createHolderActionHandler = () => "binding"\n')
  await writeFile(join(client, 'registry-generate.js'), `
    import { readFileSync, writeFileSync } from 'node:fs'
    import { join } from 'node:path'
    const args = process.argv.slice(2)
    const value = name => args[args.indexOf(name) + 1]
    if (value('--register') !== 'businesses=' + join(${JSON.stringify(root)}, 'project')) process.exit(3)
    if (value('--author-profile') !== 'businesses=business-registrar') process.exit(4)
    if (process.env.RSTACK_BREGCTL_BIN !== 'stand-in-bregctl') process.exit(5)
    const project = readFileSync(join(${JSON.stringify(root)}, 'project/registry.yaml'), 'utf8')
    writeFileSync(value('--output'), 'export const createRegistryServerClient = () => ' + JSON.stringify(project) + '\\n')
  `)
  await symlink(esbuildPackage, join(root, 'node_modules/esbuild'), 'dir')
  await writeFile(join(root, 'package-lock.json'), JSON.stringify({
    packages: {
      'node_modules/@registrystack/client': {
        version: '0.52.0-test', resolved: 'file:registry-preview-client.tgz', integrity: 'sha512-stand-in',
      },
    },
  }))
  return root
}

function withBregctl(t) {
  const previous = process.env.RSTACK_BREGCTL_BIN
  process.env.RSTACK_BREGCTL_BIN = 'stand-in-bregctl'
  t.after(() => {
    if (previous === undefined) delete process.env.RSTACK_BREGCTL_BIN
    else process.env.RSTACK_BREGCTL_BIN = previous
  })
}

async function output(t) {
  const root = await mkdtemp(join(tmpdir(), 'reference-host-client-output-'))
  t.after(() => rm(root, { recursive: true }))
  return join(root, 'client')
}

test('generates one module with the server client and the binding, and records its sources', async t => {
  withBregctl(t)
  const source = await preview(t)
  const written = await output(t)
  const provenance = await buildHostClient(source, written)

  const bytes = await readFile(join(written, 'host-client.mjs'))
  const module = await import(pathToFileURL(join(written, 'host-client.mjs')).href)
  assert.equal(module.createRegistryServerClient(), 'id: business-registration\n')
  assert.equal(module.createHolderActionHandler(), 'binding')
  assert.deepEqual(provenance.client, {
    name: '@registrystack/client', version: '0.52.0-test',
    resolved: 'file:registry-preview-client.tgz', integrity: 'sha512-stand-in',
  })
  assert.match(provenance.project.treeSha256, /^[0-9a-f]{64}$/u)
  assert.equal(provenance.output.sha256, createHash('sha256').update(bytes).digest('hex'))
  assert.deepEqual(JSON.parse(await readFile(join(written, 'host-client.json'), 'utf8')), provenance)
  await checkHostClient(source, written)
})

test('the check refuses a missing, edited or stale generated client', async t => {
  withBregctl(t)
  const source = await preview(t)
  const written = await output(t)
  await assert.rejects(checkHostClient(source, written), /missing host-client\.mjs/)

  await buildHostClient(source, written)
  await writeFile(join(written, 'host-client.mjs'), '// edited\n', { flag: 'a' })
  await assert.rejects(checkHostClient(source, written), /stale: host-client\.mjs/)

  await buildHostClient(source, written)
  await writeFile(join(source, 'project/registry.yaml'), 'id: another-project\n')
  await assert.rejects(checkHostClient(source, written), /stale: host-client\.mjs/)
})

test('refuses a client the preview lock does not pin by integrity', async t => {
  withBregctl(t)
  const source = await preview(t)
  await writeFile(join(source, 'package-lock.json'), JSON.stringify({ packages: {} }))
  await assert.rejects(buildHostClient(source, await output(t)), /does not pin/)
})

test('reports a generator failure', async t => {
  const source = await preview(t)
  await assert.rejects(buildHostClient(source, await output(t)), /could not generate the host client/)
})
