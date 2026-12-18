// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, readFile, readdir, writeFile } from 'node:fs/promises'
import { isAbsolute, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

const run = promisify(execFile)
const clientKey = 'node_modules/@registrystack/client'
const archiveName = 'registry-preview-client.tgz'
const archiveReference = 'file:' + archiveName
const integrity = bytes => 'sha512-' + createHash('sha512').update(bytes).digest('base64')

export async function previewClientArchive(archive) {
  const { stdout } = await run('tar', ['-xOf', archive, 'package/package.json'], { maxBuffer: 128 * 1024 })
  const { name, version, dependencies } = JSON.parse(stdout)
  assert.equal(name, '@registrystack/client')
  return {
    path: archive, version, dependencies,
    integrity: integrity(await readFile(archive)),
  }
}

export async function stagePreviewClient(project, archive, { pin = false } = {}) {
  const lockPath = join(project, 'package-lock.json')
  const destination = join(project, archiveName)
  const lock = JSON.parse(await readFile(lockPath, 'utf8'))
  const pkg = JSON.parse(await readFile(join(project, 'package.json'), 'utf8'))
  const client = lock.packages[clientKey]
  assert.equal(pkg.dependencies['@registrystack/client'], archiveReference)
  assert.equal(lock.packages[''].dependencies['@registrystack/client'], archiveReference)
  assert.equal(client.resolved, archiveReference)
  assert.deepEqual(client.dependencies, archive.dependencies, 'Update the starter locks when client dependencies change.')
  if (pin) {
    // Bind only the local archive identity. The dependency closure comes from
    // the checked-in lock, so candidate assembly never resolves new versions.
    client.version = archive.version
    client.integrity = archive.integrity
    await writeFile(lockPath, JSON.stringify(lock, null, 2) + '\n')
  } else {
    assert.equal(client.version, archive.version, 'The delivered lock names another client version.')
    assert.equal(client.integrity, archive.integrity, 'The delivered lock names different client bytes.')
    const delivered = await readFile(destination).catch(error => {
      if (error.code !== 'ENOENT') throw error
      return undefined
    })
    if (delivered) {
      assert.equal(integrity(delivered), archive.integrity, 'The delivered example contains different client bytes.')
      return
    }
  }
  if (archive.path !== destination) await copyFile(archive.path, destination)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [archive, directory, ...extra] = process.argv.slice(2)
  assert.ok(archive && directory && extra.length === 0 && [archive, directory].every(isAbsolute),
    'Usage: node prepare-service-preview-locks.mjs /absolute/client.tgz /absolute/service-previews')
  const client = await previewClientArchive(archive)
  // Every example with a package.json is a starter, as the lock check scans them.
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue
    const files = await readdir(join(directory, entry.name))
    if (files.includes('package.json')) await stagePreviewClient(join(directory, entry.name), client, { pin: true })
  }
}
