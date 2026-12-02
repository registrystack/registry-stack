// Generate the reference host's register-business client from the sealed preview project,
// with the pinned @registrystack/client the preview installed, and bundle it with the holder
// binding into one ESM file the host image copies. Never from the function bundle.
//
//   node build-host-client.mjs <preview directory> <output directory>          write
//   node build-host-client.mjs --check <preview directory> <output directory>  refuse stale
//
// RSTACK_BREGCTL_BIN names the bregctl that compiles the project, the same one the stack runs.
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmod, mkdtemp, mkdir, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { isAbsolute, join, relative } from 'node:path'
import { pathToFileURL } from 'node:url'

export const outputFile = 'host-client.mjs'
export const provenanceFile = 'host-client.json'
const member = 'businesses'
const authorProfile = 'business-registrar'

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

async function treeDigest(root) {
  const entries = []
  async function walk(directory) {
    for (const entry of (await readdir(directory, { withFileTypes: true })).sort((a, b) => a.name < b.name ? -1 : 1)) {
      const path = join(directory, entry.name)
      if (entry.isDirectory()) await walk(path)
      else if (entry.isFile()) entries.push([relative(root, path), sha256(await readFile(path))])
      else throw new Error('The sealed project holds an entry that is not a file or directory: ' + relative(root, path))
    }
  }
  await walk(root)
  return sha256(JSON.stringify(entries))
}

/** Generate and bundle into `output`, and return the provenance record. */
export async function buildHostClient(preview, output) {
  if (!isAbsolute(preview) || !isAbsolute(output)) throw new Error('Use absolute preview and output directories.')
  const project = join(preview, 'project')
  const clientRoot = join(preview, 'node_modules', '@registrystack', 'client')
  const clientPackage = JSON.parse(await readFile(join(clientRoot, 'package.json'), 'utf8'))
  if (clientPackage.name !== '@registrystack/client') throw new Error('The preview did not install @registrystack/client.')
  // The preview's lock pins the client package by its source and integrity.
  const lock = JSON.parse(await readFile(join(preview, 'package-lock.json'), 'utf8'))
  const locked = lock.packages?.['node_modules/@registrystack/client']
  if (locked?.version !== clientPackage.version || typeof locked.integrity !== 'string') {
    throw new Error('The preview lock does not pin the installed @registrystack/client by integrity.')
  }

  const work = await mkdtemp(join(tmpdir(), 'reference-host-client-'))
  try {
    return await generateInto(preview, output, { project, clientRoot, clientPackage, locked, work })
  } finally {
    await rm(work, { recursive: true, force: true })
  }
}

// The version line of the bregctl that compiles the project, recorded beside the client.
function bregctlVersion() {
  const bregctl = process.env.RSTACK_BREGCTL_BIN || 'bregctl'
  const result = spawnSync(bregctl, ['--version'], { encoding: 'utf8' })
  if (result.error) throw new Error('Cannot run the bregctl named by RSTACK_BREGCTL_BIN.', { cause: result.error })
  return result.stdout.trim()
}

async function generateInto(preview, output, { project, clientRoot, clientPackage, locked, work }) {
  // The generator and esbuild both resolve the client from the scratch directory.
  await symlink(join(preview, 'node_modules'), join(work, 'node_modules'), 'dir')
  const generator = spawnSync(process.execPath, [
    join(clientRoot, 'registry-generate.js'),
    '--register', member + '=' + project,
    '--author-profile', member + '=' + authorProfile,
    '--output', join(work, 'service.ts'),
  ], { encoding: 'utf8', env: process.env })
  if (generator.status !== 0) {
    throw new Error('registry-generate could not generate the host client: ' + (generator.stderr.trim() || generator.status))
  }
  const entry = join(work, 'entry.ts')
  await writeFile(entry, [
    "export { createRegistryServerClient } from './service.ts'",
    "export { createHolderActionHandler } from '@registrystack/client/holder-function'",
    '',
  ].join('\n'))
  const { build } = await import(pathToFileURL(join(preview, 'node_modules', 'esbuild', 'lib', 'main.js')).href)
  const bundled = await build({
    // Paths in the output stay relative to the scratch directory, through the node_modules
    // link, so a regeneration is byte-identical.
    absWorkingDir: work, preserveSymlinks: true,
    entryPoints: [entry], bundle: true, write: false, format: 'esm', platform: 'node', target: 'node24',
    logLevel: 'silent', legalComments: 'none',
  })
  const bytes = bundled.outputFiles[0].contents
  // The lock's source and integrity name the package npm installed. The installed tree digest
  // covers the files that actually ran, so a later edit to node_modules makes the check fail.
  const provenance = {
    client: {
      name: clientPackage.name, version: clientPackage.version, resolved: locked.resolved, integrity: locked.integrity,
      installedTreeSha256: await treeDigest(clientRoot),
    },
    project: { treeSha256: await treeDigest(project) },
    bregctl: bregctlVersion(),
    output: { file: outputFile, sha256: sha256(bytes) },
  }
  await mkdir(output, { recursive: true, mode: 0o700 })
  // The image runs as a nonroot user and Docker keeps these modes, so set them past the umask.
  for (const [name, content] of [[outputFile, bytes], [provenanceFile, JSON.stringify(provenance, null, 2) + '\n']]) {
    await writeFile(join(output, name), content)
    await chmod(join(output, name), 0o644)
  }
  return provenance
}

/** Regenerate into scratch and refuse unless `output` holds the same bytes and provenance. */
export async function checkHostClient(preview, output) {
  const fresh = await mkdtemp(join(tmpdir(), 'reference-host-client-check-'))
  try {
    await buildHostClient(preview, fresh)
    for (const name of [outputFile, provenanceFile]) {
      let current
      try {
        current = await readFile(join(output, name))
      } catch (error) {
        throw new Error(`The generated host client is missing ${name}. Run build-host-client.mjs first.`, { cause: error })
      }
      if (!current.equals(await readFile(join(fresh, name)))) {
        throw new Error(`The generated host client is stale: ${name} differs from a fresh generation.`)
      }
    }
  } finally {
    await rm(fresh, { recursive: true, force: true })
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2)
  const check = args[0] === '--check'
  const [preview, output] = check ? args.slice(1) : args
  try {
    if (check) {
      await checkHostClient(preview, output)
      console.error('The generated host client matches a fresh generation.')
    } else {
      const { client, output: written } = await buildHostClient(preview, output)
      console.error(`Generated the host client from ${client.name}@${client.version}: ${written.sha256}`)
    }
  } catch (error) {
    console.error(error.message)
    process.exitCode = 1
  }
}
